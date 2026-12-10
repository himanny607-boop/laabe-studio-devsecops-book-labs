#!/usr/bin/env python3
"""
ArgoCD GitOps Supply-Chain & Multi-Tenant Security Auditor (Pillar III: ARGO-001 .. ARGO-015)
=============================================================================================
Zero-dependency Python 3.11+ static security analyzer for ArgoCD Kubernetes
manifests and governance snapshots aligned with LS-117 and tool_246.

Supported inputs:
  - Normalized JSON snapshots (.json)
  - Native ArgoCD Kubernetes YAML manifests (.yml / .yaml):
    AppProject, Application, ApplicationSet, argocd-rbac-cm, argocd-cm,
    argocd-cmd-params-cm, Repository Secrets, and plaintext K8s Secrets.

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B argocd_gitops_auditor.py \
      --target ./gitops_manifests --json findings.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PILLAR = "argocd_gitops"
TOOL_TAG = "tool_246"
PRODUCT_LINE = "LS-117"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


RULES: dict[str, RuleMeta] = {
    "ARGO-001": RuleMeta(
        rule_id="ARGO-001",
        title="ArgoCD Application bound to unrestricted 'default' AppProject",
        severity="CRITICAL",
        cwe="CWE-269",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "NIST SP 800-204D"),
        remediation=(
            "Create dedicated tenant AppProjects with explicit sourceRepos, destinations, "
            "and resource whitelists; never deploy workloads under spec.project: default."
        ),
    ),
    "ARGO-002": RuleMeta(
        rule_id="ARGO-002",
        title="AppProject allows wildcard '*' sourceRepos or insecure non-HTTPS Git URL",
        severity="CRITICAL",
        cwe="CWE-829",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Restrict spec.sourceRepos to exact vetted HTTPS/SSH Git repository URLs "
            "owned by your organization."
        ),
    ),
    "ARGO-003": RuleMeta(
        rule_id="ARGO-003",
        title="AppProject destinations allow wildcard '*' cluster server or namespace",
        severity="CRITICAL",
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 7.2"),
        remediation=(
            "Enumerate explicit cluster URLs and namespace names in spec.destinations "
            "and never permit wildcard '*' namespace targeting."
        ),
    ),
    "ARGO-004": RuleMeta(
        rule_id="ARGO-004",
        title="argocd-rbac-cm grants policy.default: role:admin or wildcard write permissions",
        severity="CRITICAL",
        cwe="CWE-269",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2"),
        remediation=(
            "Set policy.default: '' (deny by default) in argocd-rbac-cm and bind granular "
            "project-scoped Casbin policies to OIDC groups."
        ),
    ),
    "ARGO-005": RuleMeta(
        rule_id="ARGO-005",
        title="AppProject permits wildcard clusterResourceWhitelist (group='*', kind='*')",
        severity="HIGH",
        cwe="CWE-250",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.2", "NIST SP 800-204D"),
        remediation=(
            "Remove wildcard entries from clusterResourceWhitelist and explicitly deny "
            "ClusterRole, ClusterRoleBinding, Node, and MutatingWebhookConfiguration."
        ),
    ),
    "ARGO-006": RuleMeta(
        rule_id="ARGO-006",
        title="AppProject does not enforce GPG commit signature verification (signatureKeys)",
        severity="HIGH",
        cwe="CWE-345",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Import trusted GPG public keys into argocd-gpg-keys-cm and enforce "
            "spec.signatureKeys on every production AppProject."
        ),
    ),
    "ARGO-007": RuleMeta(
        rule_id="ARGO-007",
        title="ArgoCD Git webhook lacks HMAC secret or uses plaintext HTTP endpoint",
        severity="HIGH",
        cwe="CWE-345",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.24"),
        remediation=(
            "Configure webhook.gitlab.secret / webhook.github.secret in argocd-secret "
            "and expose the webhook endpoint exclusively over TLS 1.3 HTTPS."
        ),
    ),
    "ARGO-008": RuleMeta(
        rule_id="ARGO-008",
        title="Built-in ArgoCD local 'admin' superuser account is not disabled",
        severity="HIGH",
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.2"),
        remediation=(
            "Set admin.enabled: 'false' in argocd-cm after configuring SSO/OIDC "
            "and rotate break-glass credentials in an external KMS vault."
        ),
    ),
    "ARGO-009": RuleMeta(
        rule_id="ARGO-009",
        title="Production Application enables unguarded automated sync with prune: true",
        severity="HIGH",
        cwe="CWE-284",
        compliance=("SOC 2 CC8.1", "ISO 27001:2022 A.8.32", "PCI-DSS 4.0 Req 6.5"),
        remediation=(
            "Disable automatic prune on stateful/production workloads or pair automated sync "
            "with strict AppProject syncWindows, PR approvals, and GPG verification."
        ),
    ),
    "ARGO-010": RuleMeta(
        rule_id="ARGO-010",
        title="Insecure custom Kustomize --enable-exec or legacy ConfigManagementPlugin enabled",
        severity="HIGH",
        cwe="CWE-78",
        compliance=("SOC 2 CC8.1", "SLSA Level 3", "NIST SP 800-204D"),
        remediation=(
            "Remove --enable-exec / --enable-alpha-plugins from kustomize.buildOptions and "
            "isolate any custom CMPs in read-only, non-root sidecar containers."
        ),
    ),
    "ARGO-011": RuleMeta(
        rule_id="ARGO-011",
        title="Plaintext Kubernetes Secret committed to GitOps repository instead of ESO/SOPS",
        severity="CRITICAL",
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5"),
        remediation=(
            "Remove plaintext Kubernetes Secret manifests from Git and adopt External Secrets "
            "Operator (ESO), Mozilla SOPS (KMS), or Bitnami SealedSecrets."
        ),
    ),
    "ARGO-012": RuleMeta(
        rule_id="ARGO-012",
        title="ArgoCD Repo-Server, API-Server, or Git repository disables TLS verification",
        severity="HIGH",
        cwe="CWE-295",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2"),
        remediation=(
            "Remove server.insecure=true and repository insecure=true flags; enforce TLS 1.3 "
            "minimum version and pinned internal CA bundles across all ArgoCD components."
        ),
    ),
    "ARGO-013": RuleMeta(
        rule_id="ARGO-013",
        title="ArgoCD SSO/OIDC configuration missing group claims or maps SSO directly to role:admin",
        severity="MEDIUM",
        cwe="CWE-287",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5"),
        remediation=(
            "Configure oidc.config with requestedScopes including 'groups' and map specific "
            "IdP groups to least-privilege custom roles in argocd-rbac-cm."
        ),
    ),
    "ARGO-014": RuleMeta(
        rule_id="ARGO-014",
        title="AppProject lacks orphanedResources drift detection and warning policy",
        severity="MEDIUM",
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15"),
        remediation=(
            "Enable spec.orphanedResources.warn: true on all AppProjects to immediately surface "
            "out-of-band kubectl modifications and shadow workloads."
        ),
    ),
    "ARGO-015": RuleMeta(
        rule_id="ARGO-015",
        title="Production AppProject lacks syncWindows change-freeze controls",
        severity="MEDIUM",
        cwe="CWE-693",
        compliance=("SOC 2 CC8.1", "ISO 27001:2022 A.8.32"),
        remediation=(
            "Define spec.syncWindows on production AppProjects to enforce approved deployment "
            "windows and emergency freeze blocks."
        ),
    ),
}


@dataclass
class Finding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    resource: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    evidence: str,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        title=meta.title,
        severity=meta.severity,
        resource=resource,
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta.remediation,
        cwe=meta.cwe,
        compliance=list(meta.compliance),
        metadata=metadata or {"tool": TOOL_TAG, "product_line": PRODUCT_LINE},
    )


# ---------------------------------------------------------------------------
# JSON Snapshot Auditor
# ---------------------------------------------------------------------------
def audit_argocd_json(data: dict[str, Any], file_path: str = "<memory.json>") -> list[Finding]:
    """Audit a normalized ArgoCD GitOps security snapshot JSON."""
    findings: list[Finding] = []

    # Applications (ARGO-001, ARGO-009)
    for app in data.get("applications", []):
        name = str(app.get("name", "unnamed_app"))
        line = int(app.get("line", 1))
        project = str(app.get("project", "default"))
        env = str(app.get("environment", "prod")).lower()

        if project == "default":
            findings.append(
                _make_finding(
                    "ARGO-001",
                    f"Application:{name}",
                    file_path,
                    line,
                    f"Application '{name}' deploys under unrestricted spec.project='default'",
                )
            )

        sync_policy = app.get("sync_policy") or {}
        auto = sync_policy.get("automated")
        if isinstance(auto, dict) and env in ("prod", "production"):
            if auto.get("prune") is True and not app.get("protected_by_sync_window"):
                findings.append(
                    _make_finding(
                        "ARGO-009",
                        f"Application:{name}",
                        file_path,
                        line,
                        f"Production Application '{name}' enables automated sync with prune=true without change-window guard",
                    )
                )

    # AppProjects (ARGO-002, 003, 005, 006, 014, 015)
    for proj in data.get("app_projects", []):
        pname = str(proj.get("name", "unnamed_project"))
        line = int(proj.get("line", 1))
        env = str(proj.get("environment", "prod")).lower()

        source_repos = [str(r) for r in proj.get("source_repos", [])]
        if "*" in source_repos or any(r.startswith("http://") for r in source_repos):
            findings.append(
                _make_finding(
                    "ARGO-002",
                    f"AppProject:{pname}",
                    file_path,
                    line,
                    f"AppProject '{pname}' has wildcard or plaintext HTTP sourceRepos: {source_repos}",
                )
            )

        destinations = proj.get("destinations", [])
        for dest in destinations:
            srv = str(dest.get("server", ""))
            ns = str(dest.get("namespace", ""))
            if srv == "*" or ns == "*":
                findings.append(
                    _make_finding(
                        "ARGO-003",
                        f"AppProject:{pname}",
                        file_path,
                        line,
                        f"AppProject '{pname}' destination allows wildcard server='{srv}' or namespace='{ns}'",
                    )
                )
                break

        crw = proj.get("cluster_resource_whitelist", [])
        for item in crw:
            if str(item.get("group", "")) == "*" and str(item.get("kind", "")) == "*":
                findings.append(
                    _make_finding(
                        "ARGO-005",
                        f"AppProject:{pname}",
                        file_path,
                        line,
                        f"AppProject '{pname}' permits wildcard clusterResourceWhitelist (group='*', kind='*')",
                    )
                )
                break

        sig_keys = proj.get("signature_keys", [])
        if len(sig_keys) == 0:
            findings.append(
                _make_finding(
                    "ARGO-006",
                    f"AppProject:{pname}",
                    file_path,
                    line,
                    f"AppProject '{pname}' has empty signatureKeys (GPG commit verification disabled)",
                )
            )

        orphaned = proj.get("orphaned_resources")
        if not orphaned or (isinstance(orphaned, dict) and orphaned.get("warn") is False):
            findings.append(
                _make_finding(
                    "ARGO-014",
                    f"AppProject:{pname}",
                    file_path,
                    line,
                    f"AppProject '{pname}' lacks orphanedResources.warn=true drift detection",
                )
            )

        sync_windows = proj.get("sync_windows", [])
        if env in ("prod", "production") and len(sync_windows) == 0:
            findings.append(
                _make_finding(
                    "ARGO-015",
                    f"AppProject:{pname}",
                    file_path,
                    line,
                    f"Production AppProject '{pname}' defines no syncWindows change-freeze policy",
                )
            )

    # RBAC ConfigMap (ARGO-004)
    rbac = data.get("rbac")
    if isinstance(rbac, dict):
        default_pol = str(rbac.get("policy_default", "")).strip()
        csv_text = str(rbac.get("policy_csv", ""))
        if default_pol in ("role:admin", "admin") or re.search(r"p\s*,\s*[^,\n]+,\s*\*,\s*\*,\s*\*,\s*allow", csv_text):
            findings.append(
                _make_finding(
                    "ARGO-004",
                    "ConfigMap:argocd-rbac-cm",
                    file_path,
                    1,
                    f"argocd-rbac-cm has unsafe policy.default='{default_pol}' or wildcard allow policy",
                )
            )

    # Core argocd-cm / Server Config (ARGO-007, 008, 010, 012, 013)
    cm = data.get("argocd_cm")
    if isinstance(cm, dict):
        if cm.get("webhook_secret_configured") is False or str(cm.get("webhook_url", "")).startswith("http://"):
            findings.append(
                _make_finding(
                    "ARGO-007",
                    "ConfigMap:argocd-cm",
                    file_path,
                    1,
                    f"Webhook lacks HMAC secret or uses plaintext HTTP ({cm.get('webhook_url')})",
                )
            )
        if cm.get("admin_enabled") is True or str(cm.get("admin.enabled", "")).lower() == "true":
            findings.append(
                _make_finding(
                    "ARGO-008",
                    "ConfigMap:argocd-cm",
                    file_path,
                    1,
                    "Built-in local 'admin' account remains enabled in argocd-cm",
                )
            )
        k_opts = str(cm.get("kustomize_build_options", cm.get("kustomize.buildOptions", "")))
        if "--enable-exec" in k_opts or "--enable-alpha-plugins" in k_opts or cm.get("legacy_config_management_plugins"):
            findings.append(
                _make_finding(
                    "ARGO-010",
                    "ConfigMap:argocd-cm",
                    file_path,
                    1,
                    f"Insecure Kustomize/CMP execution enabled: '{k_opts or 'legacy_config_management_plugins'}'",
                )
            )
        tls_min = str(cm.get("tls_min_version", "1.3"))
        if cm.get("server_insecure") is True or cm.get("repo_insecure") is True or tls_min in ("1.0", "1.1", "1.2"):
            findings.append(
                _make_finding(
                    "ARGO-012",
                    "ConfigMap:argocd-cmd-params-cm",
                    file_path,
                    1,
                    f"TLS weakened or disabled (server_insecure={cm.get('server_insecure')}, repo_insecure={cm.get('repo_insecure')}, tls_min={tls_min})",
                )
            )
        if cm.get("sso_enabled") is False or (cm.get("sso_enabled") is True and not cm.get("sso_groups_mapped")):
            findings.append(
                _make_finding(
                    "ARGO-013",
                    "ConfigMap:argocd-cm",
                    file_path,
                    1,
                    "ArgoCD SSO/OIDC missing or not mapped to least-privilege IdP groups",
                )
            )

    # Repositories (ARGO-012)
    for repo in data.get("repositories", []):
        rurl = str(repo.get("url", "unknown_repo"))
        if repo.get("insecure") is True or repo.get("insecureIgnoreHostKey") is True:
            findings.append(
                _make_finding(
                    "ARGO-012",
                    f"Repository:{rurl}",
                    file_path,
                    int(repo.get("line", 1)),
                    f"Repository '{rurl}' disables TLS/SSH host key verification",
                )
            )

    # Git-committed K8s Secrets (ARGO-011)
    for sec in data.get("git_secrets", []):
        sname = str(sec.get("name", "unnamed_secret"))
        enc = str(sec.get("encryption", "plaintext")).lower()
        if enc in ("plaintext", "base64", "none", ""):
            findings.append(
                _make_finding(
                    "ARGO-011",
                    f"Secret:{sname}",
                    file_path,
                    int(sec.get("line", 1)),
                    f"Plaintext/base64 Kubernetes Secret '{sname}' committed to Git instead of ESO/SOPS/SealedSecret",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Native Kubernetes / ArgoCD Multi-Document YAML Auditor (.yml / .yaml)
# ---------------------------------------------------------------------------
def _split_yaml_docs(yaml_text: str) -> list[tuple[int, str]]:
    """Split multi-document YAML on '---' preserving starting line numbers."""
    docs: list[tuple[int, str]] = []
    cur: list[str] = []
    start_line = 1
    for idx, line in enumerate(yaml_text.splitlines(), start=1):
        if re.match(r"^---\s*(#.*)?$", line):
            if cur and "\n".join(cur).strip():
                docs.append((start_line, "\n".join(cur)))
            cur = []
            start_line = idx + 1
        else:
            if not cur and line.strip():
                start_line = idx
            cur.append(line)
    if cur and "\n".join(cur).strip():
        docs.append((start_line, "\n".join(cur)))
    return docs


def _extract_meta_name(doc: str) -> str:
    m_meta = re.search(r"metadata\s*:\s*\n((?:\s+.*\n?)+)", doc)
    if m_meta:
        m_name = re.search(r"^\s+name\s*:\s*['\"]?([a-zA-Z0-9._\-]+)['\"]?", m_meta.group(1), re.MULTILINE)
        if m_name:
            return m_name.group(1)
    return "unnamed"


def audit_argocd_yaml(yaml_text: str, file_path: str = "<argocd.yaml>") -> list[Finding]:
    """Audit native ArgoCD & GitOps Kubernetes YAML manifests (zero third-party deps)."""
    findings: list[Finding] = []

    for start_line, doc in _split_yaml_docs(yaml_text):
        m_kind = re.search(r"^kind\s*:\s*['\"]?([A-Za-z0-9]+)['\"]?", doc, re.MULTILINE)
        if not m_kind:
            continue
        kind = m_kind.group(1)
        name = _extract_meta_name(doc)

        # Application / ApplicationSet -> ARGO-001, ARGO-009
        if kind in ("Application", "ApplicationSet"):
            m_proj = re.search(r"^\s+project\s*:\s*['\"]?([a-zA-Z0-9._\-]+)['\"]?", doc, re.MULTILINE)
            if m_proj and m_proj.group(1) == "default":
                findings.append(
                    _make_finding(
                        "ARGO-001",
                        f"{kind}:{name}",
                        file_path,
                        start_line,
                        f"{kind} '{name}' targets dangerous 'default' AppProject",
                    )
                )
            if re.search(r"^\s+automated\s*:", doc, re.MULTILINE) and re.search(r"^\s+prune\s*:\s*true\b", doc, re.MULTILINE):
                is_prod = bool(re.search(r"prod|production|lakehouse", name + "\n" + doc, re.IGNORECASE))
                if is_prod and "sync-window-enforced" not in doc:
                    findings.append(
                        _make_finding(
                            "ARGO-009",
                            f"{kind}:{name}",
                            file_path,
                            start_line,
                            f"Production {kind} '{name}' enables automated sync with prune: true",
                        )
                    )

        # AppProject -> ARGO-002, ARGO-003, ARGO-005, ARGO-006, ARGO-014, ARGO-015
        elif kind == "AppProject":
            # ARGO-002: sourceRepos wildcard or http://
            m_src = re.search(r"sourceRepos\s*:\s*\n((?:\s+-\s+.*\n?)+)", doc)
            if m_src:
                src_block = m_src.group(1)
                if re.search(r"-\s*['\"]?\*['\"]?\s*$", src_block, re.MULTILINE) or "http://" in src_block:
                    findings.append(
                        _make_finding(
                            "ARGO-002",
                            f"AppProject:{name}",
                            file_path,
                            start_line,
                            f"AppProject '{name}' allows wildcard '*' or plaintext HTTP in sourceRepos",
                        )
                    )

            # ARGO-003: destinations wildcard server or namespace
            m_dest = re.search(r"destinations\s*:\s*\n((?:\s+.*\n?)+?)(?=\n\s{2}[a-zA-Z]|\Z)", doc)
            if m_dest:
                dest_block = m_dest.group(1)
                if re.search(r"(?:server|namespace)\s*:\s*['\"]?\*['\"]?\s*$", dest_block, re.MULTILINE):
                    findings.append(
                        _make_finding(
                            "ARGO-003",
                            f"AppProject:{name}",
                            file_path,
                            start_line,
                            f"AppProject '{name}' permits wildcard '*' server or namespace in destinations",
                        )
                    )

            # ARGO-005: clusterResourceWhitelist wildcard
            m_crw = re.search(r"clusterResourceWhitelist\s*:\s*\n((?:\s+.*\n?)+?)(?=\n\s{2}[a-zA-Z]|\Z)", doc)
            if m_crw:
                crw_block = m_crw.group(1)
                if re.search(r"group\s*:\s*['\"]?\*['\"]?", crw_block) and re.search(r"kind\s*:\s*['\"]?\*['\"]?", crw_block):
                    findings.append(
                        _make_finding(
                            "ARGO-005",
                            f"AppProject:{name}",
                            file_path,
                            start_line,
                            f"AppProject '{name}' grants wildcard clusterResourceWhitelist (group: '*', kind: '*')",
                        )
                    )

            # ARGO-006: signatureKeys
            if not re.search(r"^\s+signatureKeys\s*:", doc, re.MULTILINE) or re.search(r"signatureKeys\s*:\s*\[\s*\]", doc):
                findings.append(
                    _make_finding(
                        "ARGO-006",
                        f"AppProject:{name}",
                        file_path,
                        start_line,
                        f"AppProject '{name}' omits GPG signatureKeys verification",
                    )
                )

            # ARGO-014: orphanedResources
            if not re.search(r"^\s+orphanedResources\s*:", doc, re.MULTILINE) or re.search(r"warn\s*:\s*false\b", doc):
                findings.append(
                    _make_finding(
                        "ARGO-014",
                        f"AppProject:{name}",
                        file_path,
                        start_line,
                        f"AppProject '{name}' lacks orphanedResources.warn: true monitoring",
                    )
                )

            # ARGO-015: syncWindows on production AppProjects
            if re.search(r"prod|production|lakehouse|payments|core", name, re.IGNORECASE):
                if not re.search(r"^\s+syncWindows\s*:", doc, re.MULTILINE) or re.search(r"syncWindows\s*:\s*\[\s*\]", doc):
                    findings.append(
                        _make_finding(
                            "ARGO-015",
                            f"AppProject:{name}",
                            file_path,
                            start_line,
                            f"Production AppProject '{name}' omits syncWindows change-freeze controls",
                        )
                    )

        # ConfigMaps -> argocd-rbac-cm, argocd-cm, argocd-cmd-params-cm
        elif kind == "ConfigMap":
            if name == "argocd-rbac-cm":
                if re.search(r"policy\.default\s*:\s*['\"]?role:admin['\"]?", doc) or re.search(
                    r"p\s*,\s*[^,\n]+,\s*\*,\s*\*,\s*\*,\s*allow", doc
                ):
                    findings.append(
                        _make_finding(
                            "ARGO-004",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-rbac-cm configures policy.default: role:admin or wildcard write policy",
                        )
                    )
                if re.search(r"g\s*,\s*[^,\n]+,\s*role:admin", doc) and "oidc-breakglass" not in doc.lower():
                    if "everyone" in doc.lower() or "developers" in doc.lower() or "all-users" in doc.lower():
                        findings.append(
                            _make_finding(
                                "ARGO-013",
                                f"ConfigMap:{name}",
                                file_path,
                                start_line,
                                "argocd-rbac-cm maps broad SSO group directly to role:admin",
                            )
                        )
            elif name == "argocd-cm":
                if not re.search(r"admin\.enabled\s*:\s*['\"]?false['\"]?", doc):
                    findings.append(
                        _make_finding(
                            "ARGO-008",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-cm does not explicitly disable built-in admin account (admin.enabled: 'false')",
                        )
                    )
                if re.search(r"--enable-exec|--enable-alpha-plugins|configManagementPlugins\s*:", doc):
                    findings.append(
                        _make_finding(
                            "ARGO-010",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-cm enables insecure Kustomize exec/alpha plugins or legacy CMP",
                        )
                    )
                if "url: http://" in doc or "webhook" in doc and "http://" in doc:
                    findings.append(
                        _make_finding(
                            "ARGO-007",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-cm exposes plaintext HTTP URL for ArgoCD/webhook endpoints",
                        )
                    )
                if not re.search(r"(oidc\.config|dex\.config)\s*:", doc) or (
                    "oidc.config" in doc and "groups" not in doc
                ):
                    findings.append(
                        _make_finding(
                            "ARGO-013",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-cm omits OIDC/Dex SSO configuration or 'groups' scope",
                        )
                    )
            elif name == "argocd-cmd-params-cm":
                if re.search(r"server\.insecure\s*:\s*['\"]?true['\"]?", doc) or re.search(
                    r"tls\.minversion\s*:\s*['\"]?1\.[012]['\"]?", doc
                ):
                    findings.append(
                        _make_finding(
                            "ARGO-012",
                            f"ConfigMap:{name}",
                            file_path,
                            start_line,
                            "argocd-cmd-params-cm enables server.insecure=true or TLS < 1.3",
                        )
                    )

        # Secret -> ARGO-007, ARGO-011, ARGO-012
        elif kind == "Secret":
            if name == "argocd-secret":
                if re.search(r"webhook\.(gitlab|github|bitbucket)\.secret\s*:\s*['\"]?['\"]?\s*$", doc, re.MULTILINE):
                    findings.append(
                        _make_finding(
                            "ARGO-007",
                            f"Secret:{name}",
                            file_path,
                            start_line,
                            "argocd-secret leaves Git webhook HMAC secret empty",
                        )
                    )
            elif "argocd.argoproj.io/secret-type: repository" in doc:
                if re.search(r"^\s+insecure\s*:\s*['\"]?true['\"]?", doc, re.MULTILINE) or re.search(
                    r"insecureIgnoreHostKey\s*:\s*['\"]?true['\"]?", doc
                ):
                    findings.append(
                        _make_finding(
                            "ARGO-012",
                            f"RepositorySecret:{name}",
                            file_path,
                            start_line,
                            f"ArgoCD repository Secret '{name}' disables TLS/SSH verification (insecure: true)",
                        )
                    )
            else:
                # Regular K8s Secret committed to Git
                is_sops = "sops:" in doc and "ENC[AES256_GCM" in doc
                if not is_sops and (re.search(r"^(?:stringData|data)\s*:", doc, re.MULTILINE)):
                    findings.append(
                        _make_finding(
                            "ARGO-011",
                            f"Secret:{name}",
                            file_path,
                            start_line,
                            f"Plaintext/base64 Kubernetes Secret '{name}' committed to Git instead of ESO/SOPS/SealedSecret",
                        )
                    )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Dispatch a single file to the appropriate ArgoCD parser."""
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")
    if suffix == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict) and any(
            k in payload for k in ("applications", "app_projects", "rbac", "argocd_cm", "repositories", "git_secrets")
        ):
            return audit_argocd_json(payload, str(path))
        return []
    if suffix in (".yml", ".yaml"):
        if any(
            marker in text
            for marker in (
                "argoproj.io",
                "kind: AppProject",
                "kind: Application",
                "argocd-rbac-cm",
                "argocd-cm",
                "argocd-cmd-params-cm",
                "argocd-secret",
                "kind: Secret",
            )
        ):
            return audit_argocd_yaml(text, str(path))
    return []


def audit_path(target: Path) -> list[Finding]:
    """Recursively audit a file or directory for ArgoCD GitOps findings."""
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    for item in sorted(target.rglob("*")):
        if item.is_file() and item.suffix.lower() in (".json", ".yml", ".yaml"):
            findings.extend(audit_file(item))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ArgoCD GitOps Security Auditor (ARGO-001..015)")
    parser.add_argument("--target", required=True, help="File or directory to audit (.json, .yml, .yaml)")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON findings")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to trigger exit code 2",
    )
    args = parser.parse_args(argv)

    findings = audit_path(Path(args.target))
    report = {
        "pillar": PILLAR,
        "tool": TOOL_TAG,
        "product_line": PRODUCT_LINE,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
