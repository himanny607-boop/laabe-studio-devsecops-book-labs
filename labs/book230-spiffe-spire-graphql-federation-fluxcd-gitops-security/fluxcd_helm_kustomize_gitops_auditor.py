#!/usr/bin/env python3
"""Pillar III: Helm, Kustomize & FluxCD GitOps Supply-Chain Auditor.

Zero-dependency Python 3 standard library static auditor and multi-document YAML
subset parser aligned with LS-138 and tool_303 for Book230_EN:
  SPIFFE/SPIRE, GraphQL Federation & FluxCD GitOps Security.

Rules implemented: FLX-001 through FLX-015 (15 deterministic rules).
Runtime purity: 100% Python 3 stdlib, safe for PYTHONDONTWRITEBYTECODE=1 python3 -B.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any


PILLAR_NAME = "fluxcd-helm-kustomize-gitops"
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ALLOWED_EXTENSIONS = {".yaml", ".yml", ".json", ".toml", ".sh", ".tpl"}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "FLX-001": {
        "rule_id": "FLX-001",
        "name": "MissingFluxServiceAccountName",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "frameworks": ["NIST SP 800-207", "SLSA v1.0", "CIS Kubernetes", "SOC 2 CC6.3"],
        "short_description": "FluxCD Kustomization or HelmRelease omits spec.serviceAccountName, defaulting to cluster-admin controller privileges.",
        "remediation": "Set spec.serviceAccountName on every tenant Kustomization and HelmRelease and enforce --no-cross-namespace-refs=true.",
    },
    "FLX-002": {
        "rule_id": "FLX-002",
        "name": "UnverifiedOciOrGitSourceArtifact",
        "severity": "CRITICAL",
        "cwe": "CWE-345",
        "frameworks": ["SLSA v1.0", "NIST SP 800-207", "DORA Art.9"],
        "short_description": "FluxCD OCIRepository or GitRepository lacks cryptographic spec.verify (Cosign, Notation, or PGP) verification.",
        "remediation": "Configure spec.verify with provider: cosign (keyless OIDC or KMS public key) on OCIRepository and OpenPGP on GitRepository.",
    },
    "FLX-003": {
        "rule_id": "FLX-003",
        "name": "MutableImageOrChartTagWithoutDigest",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "frameworks": ["SLSA v1.0", "CIS Kubernetes", "SOC 2 CC8.1"],
        "short_description": "Container image or OCI artifact uses mutable tag (:latest/:main/:dev) or omits immutable @sha256: digest pinning.",
        "remediation": "Pin all production container images and OCI Helm artifacts to immutable @sha256:<64-hex> digests.",
    },
    "FLX-004": {
        "rule_id": "FLX-004",
        "name": "InsecurePlaintextGitOpsRepositoryUrl",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "frameworks": ["NIST SP 800-207", "SLSA v1.0", "DORA Art.9"],
        "short_description": "HelmRepository, OCIRepository, or GitRepository uses plaintext http:// URL or sets spec.insecure: true.",
        "remediation": "Use https://, oci:// with TLS, or ssh:// with pinned known_hosts and set insecure: false.",
    },
    "FLX-005": {
        "rule_id": "FLX-005",
        "name": "DestructiveForceOrDisabledPrune",
        "severity": "MEDIUM",
        "cwe": "CWE-668",
        "frameworks": ["SOC 2 CC8.1", "DORA Art.11"],
        "short_description": "Flux Kustomization sets spec.force: true (destructive recreate) or spec.prune: false (orphaned resource persistence).",
        "remediation": "Set spec.prune: true to garbage-collect removed resources and keep spec.force: false in production.",
    },
    "FLX-006": {
        "rule_id": "FLX-006",
        "name": "UnpinnedKustomizeRemoteBaseRef",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "frameworks": ["SLSA v1.0", "SOC 2 CC8.1"],
        "short_description": "Kustomization remote resource/base references mutable branch (?ref=main or ?ref=master) instead of immutable commit SHA.",
        "remediation": "Pin remote Kustomize bases to full 40-character Git commit SHAs or verified OCI artifacts.",
    },
    "FLX-007": {
        "rule_id": "FLX-007",
        "name": "DisabledContainerSecurityContext",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "frameworks": ["CIS Kubernetes", "NIST SP 800-207", "SOC 2 CC6.1"],
        "short_description": "Helm values or workload manifest enables privileged containers, root execution, privilege escalation, or writable rootfs.",
        "remediation": "Enforce runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, and drop ALL capabilities.",
    },
    "FLX-008": {
        "rule_id": "FLX-008",
        "name": "PlaintextGitOpsSecretCommitted",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.7", "DORA Art.9"],
        "short_description": "Plaintext secret literal committed in values.yaml, Secret manifest, or Kustomize secretGenerator without SOPS/SealedSecrets.",
        "remediation": "Encrypt GitOps secrets with Mozilla SOPS + KMS/Age, Bitnami SealedSecrets, or External Secrets Operator.",
    },
    "FLX-009": {
        "rule_id": "FLX-009",
        "name": "CrossNamespaceSourceRefEscalation",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "frameworks": ["NIST SP 800-207", "CIS Kubernetes", "SOC 2 CC6.3"],
        "short_description": "Flux resource spec.sourceRef.namespace points to a different namespace, enabling cross-tenant artifact hijacking.",
        "remediation": "Keep sourceRef inside the tenant namespace and enable --no-cross-namespace-refs=true on all Flux controllers.",
    },
    "FLX-010": {
        "rule_id": "FLX-010",
        "name": "UnsafeHelmReleaseRemediationOrCrdValidation",
        "severity": "MEDIUM",
        "cwe": "CWE-754",
        "frameworks": ["DORA Art.11", "SOC 2 CC8.1"],
        "short_description": "HelmRelease lacks install/upgrade remediation retries/rollback safety or disables OpenAPI/CRD upgrade validation.",
        "remediation": "Configure install/upgrade remediation.retries >= 3 with remediateLastFailure: true and keep OpenAPI validation enabled.",
    },
    "FLX-011": {
        "rule_id": "FLX-011",
        "name": "KustomizeExecPluginArbitraryCodeExecution",
        "severity": "CRITICAL",
        "cwe": "CWE-94",
        "frameworks": ["SLSA v1.0", "CIS Kubernetes", "OWASP API8"],
        "short_description": "Kustomize configuration enables alpha/exec KRM plugins (--enable-alpha-plugins / --enable-exec / exec function).",
        "remediation": "Disable Kustomize exec and alpha plugins inside kustomize-controller; allow only built-in declarative transformers.",
    },
    "FLX-012": {
        "rule_id": "FLX-012",
        "name": "GitOpsClusterAdminOrWildcardRbac",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "frameworks": ["NIST SP 800-207", "CIS Kubernetes", "SOC 2 CC6.3"],
        "short_description": "GitOps RBAC manifest binds cluster-admin or grants wildcard '*' verbs/resources in Role or ClusterRole.",
        "remediation": "Scope tenant Flux reconcilers to namespace-local Roles with explicit API groups, resources, and least-privilege verbs.",
    },
    "FLX-013": {
        "rule_id": "FLX-013",
        "name": "MissingFluxControllerNetworkIsolation",
        "severity": "MEDIUM",
        "cwe": "CWE-284",
        "frameworks": ["NIST SP 800-207", "CIS Kubernetes", "DORA Art.9"],
        "short_description": "Flux controller deployment lacks default-deny NetworkPolicy or allows unrestricted 0.0.0.0/0 egress.",
        "remediation": "Apply default-deny ingress/egress NetworkPolicies in flux-system allowing only Git, OCI registry, KMS, and Kubernetes API endpoints.",
    },
    "FLX-014": {
        "rule_id": "FLX-014",
        "name": "UnauthenticatedFluxWebhookReceiver",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "frameworks": ["OWASP API2", "SLSA v1.0", "DORA Art.9"],
        "short_description": "Flux notification Receiver omits spec.secretRef HMAC token or exposes webhook over unencrypted http:// without IP allowlist.",
        "remediation": "Require spec.secretRef with high-entropy HMAC tokens, terminate TLS at ingress, and restrict webhook source CIDRs.",
    },
    "FLX-015": {
        "rule_id": "FLX-015",
        "name": "UnsignedImageUpdateAutomationCommit",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "frameworks": ["SLSA v1.0", "SOC 2 CC8.1", "DORA Art.9"],
        "short_description": "Flux ImageUpdateAutomation omits spec.git.commit.signingKey or ImagePolicy uses unconstrained wildcard filters.",
        "remediation": "Configure GPG/SSH commit signingKey on ImageUpdateAutomation and restrict ImagePolicy to pinned semver ranges.",
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic finding emitted by Pillar III."""

    rule_id: str
    pillar: str
    severity: str
    cwe: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str = ""
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class YamlDocument:
    """Parsed single document from a multi-document Kubernetes/Flux YAML stream."""

    start_line: int
    raw_text: str
    data: dict[str, Any]

    @property
    def api_version(self) -> str:
        return str(self.data.get("apiVersion", ""))

    @property
    def kind(self) -> str:
        return str(self.data.get("kind", ""))

    @property
    def metadata(self) -> dict[str, Any]:
        m = self.data.get("metadata")
        return m if isinstance(m, dict) else {}

    @property
    def spec(self) -> dict[str, Any]:
        s = self.data.get("spec")
        return s if isinstance(s, dict) else {}


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    # Strip trailing inline comment outside quotes
    if " #" in val:
        val = val.split(" #", 1)[0].strip()
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if re.match(r"^-?\d+$", val):
        return int(val)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(x) for x in inner.split(",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in inner.split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                out[k.strip().strip('"').strip("'")] = _parse_scalar(v)
        return out
    return val


def _parse_yaml_block(lines: list[tuple[int, str]], start_idx: int, min_indent: int) -> tuple[Any, int]:
    """Recursive indentation-aware YAML subset parser supporting nested dicts and lists."""
    result_dict: dict[str, Any] = {}
    result_list: list[Any] = []
    mode: str | None = None
    idx = start_idx
    n = len(lines)

    while idx < n:
        _lineno, line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent < min_indent:
            break

        if stripped.startswith("- ") or stripped == "-":
            if mode is None:
                mode = "list"
            elif mode != "list":
                break
            item_rest = stripped[1:].strip()
            idx += 1
            if not item_rest:
                child, idx = _parse_yaml_block(lines, idx, indent + 1)
                result_list.append(child)
            elif ":" in item_rest and not item_rest.startswith(("http://", "https://", "oci://", "ssh://")):
                k_part, v_part = item_rest.split(":", 1)
                k = k_part.strip().strip('"').strip("'")
                item_obj: dict[str, Any] = {}
                if v_part.strip():
                    item_obj[k] = _parse_scalar(v_part)
                else:
                    child, idx = _parse_yaml_block(lines, idx, indent + 2)
                    item_obj[k] = child
                # Merge additional sibling keys indented deeper than '-'
                if idx < n:
                    next_line = lines[idx][1]
                    next_stripped = next_line.strip()
                    next_indent = len(next_line) - len(next_line.lstrip(" "))
                    if next_stripped and not next_stripped.startswith("#") and next_indent > indent and not next_stripped.startswith("- "):
                        extra, idx = _parse_yaml_block(lines, idx, next_indent)
                        if isinstance(extra, dict):
                            item_obj.update(extra)
                result_list.append(item_obj)
            else:
                result_list.append(_parse_scalar(item_rest))
        elif ":" in stripped:
            if mode is None:
                mode = "dict"
            elif mode != "dict":
                break
            k_part, v_part = stripped.split(":", 1)
            key = k_part.strip().strip('"').strip("'")
            val_str = v_part.strip()
            idx += 1
            if val_str in {"|", ">", "|-", ">-"}:
                block_lines: list[str] = []
                while idx < n:
                    b_line = lines[idx][1]
                    b_indent = len(b_line) - len(b_line.lstrip(" "))
                    if b_line.strip() and b_indent <= indent:
                        break
                    block_lines.append(b_line.strip())
                    idx += 1
                result_dict[key] = "\n".join(block_lines)
            elif val_str:
                result_dict[key] = _parse_scalar(val_str)
            else:
                # Peek ahead to determine whether nested block exists
                peek = idx
                while peek < n and (not lines[peek][1].strip() or lines[peek][1].strip().startswith("#")):
                    peek += 1
                if peek < n:
                    next_indent = len(lines[peek][1]) - len(lines[peek][1].lstrip(" "))
                    if next_indent > indent or (next_indent == indent and lines[peek][1].strip().startswith("- ")):
                        child, idx = _parse_yaml_block(lines, peek, next_indent)
                        result_dict[key] = child
                    else:
                        result_dict[key] = {}
                else:
                    result_dict[key] = {}
        else:
            idx += 1

    if mode == "list":
        return result_list, idx
    return result_dict, idx


def parse_multi_yaml(text: str) -> list[YamlDocument]:
    """Parse a multi-document YAML stream into structured YamlDocument objects."""
    raw_lines = text.splitlines()
    chunks: list[tuple[int, list[tuple[int, str]]]] = []
    cur_start = 1
    cur_lines: list[tuple[int, str]] = []

    for idx, line in enumerate(raw_lines, start=1):
        if line.strip() == "---":
            if any(l.strip() and not l.strip().startswith("#") for _, l in cur_lines):
                chunks.append((cur_start, cur_lines))
            cur_start = idx + 1
            cur_lines = []
        elif line.strip() == "...":
            if any(l.strip() and not l.strip().startswith("#") for _, l in cur_lines):
                chunks.append((cur_start, cur_lines))
            cur_start = idx + 1
            cur_lines = []
        else:
            cur_lines.append((idx, line))

    if any(l.strip() and not l.strip().startswith("#") for _, l in cur_lines):
        chunks.append((cur_start, cur_lines))

    docs: list[YamlDocument] = []
    for start_line, doc_lines in chunks:
        parsed, _ = _parse_yaml_block(doc_lines, 0, 0)
        data = parsed if isinstance(parsed, dict) else {}
        raw_doc = "\n".join(l for _, l in doc_lines)
        docs.append(YamlDocument(start_line=start_line, raw_text=raw_doc, data=data))
    return docs


def get_nested(mapping: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = mapping
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        cwe=meta["cwe"],
        title=meta["name"],
        file_path=file_path,
        line=line,
        message=message,
        remediation=meta["remediation"],
        evidence=evidence.strip()[:220],
        frameworks=list(meta["frameworks"]),
    )


def _find_line_in_doc(doc: YamlDocument, pattern: re.Pattern[str]) -> tuple[int, str] | None:
    for offset, line in enumerate(doc.raw_text.splitlines()):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if pattern.search(line):
            return doc.start_line + offset, s
    return None


def _is_flux_kustomization(doc: YamlDocument) -> bool:
    return doc.kind == "Kustomization" and "kustomize.toolkit.fluxcd.io" in doc.api_version


def _is_kustomize_config(doc: YamlDocument) -> bool:
    return (doc.kind == "Kustomization" and "kustomize.config.k8s.io" in doc.api_version) or (
        not doc.kind and any(k in doc.data for k in ("resources", "bases", "secretGenerator", "helmCharts"))
    )


def audit_text(text: str, file_path: str = "<memory>") -> list[Finding]:
    """Audit FluxCD CRDs, Helm values/releases, Kustomize overlays, and GitOps RBAC/NetPol manifests."""
    findings: list[Finding] = []
    docs = parse_multi_yaml(text)

    # Pre-scan file-level presence of default-deny NetworkPolicy for FLX-013
    has_flux_controller_deploy = False
    flux_deploy_line = 1
    has_default_deny_netpol = False

    for doc in docs:
        api = doc.api_version
        kind = doc.kind
        meta = doc.metadata
        spec = doc.spec
        ns = str(meta.get("namespace", ""))

        # FLX-001: Flux Kustomization or HelmRelease missing spec.serviceAccountName
        if _is_flux_kustomization(doc) or kind == "HelmRelease":
            sa = spec.get("serviceAccountName")
            if not sa or not str(sa).strip():
                findings.append(
                    _make_finding(
                        "FLX-001",
                        file_path,
                        doc.start_line,
                        f"Flux {kind} '{meta.get('name', 'unnamed')}' omits spec.serviceAccountName (defaults to cluster-admin controller SA).",
                        f"kind: {kind}",
                    )
                )

        # FLX-002: OCIRepository or GitRepository missing spec.verify
        if kind in {"OCIRepository", "GitRepository"} and "source.toolkit.fluxcd.io" in api:
            verify = spec.get("verify")
            if not isinstance(verify, dict) or not verify:
                findings.append(
                    _make_finding(
                        "FLX-002",
                        file_path,
                        doc.start_line,
                        f"Flux {kind} '{meta.get('name', 'unnamed')}' lacks cryptographic spec.verify (Cosign/Notation/PGP).",
                        f"kind: {kind}",
                    )
                )

        # FLX-003: Mutable image/OCI tag (:latest/:main/:dev or missing @sha256:)
        img_re = re.compile(
            r"""\b(?:image|repository)\s*:\s*["']?([a-zA-Z0-9._/-]+:(?:latest|main|master|dev|edge|nightly))["']?|\btag\s*:\s*["']?(latest|main|master|dev|edge|nightly)["']?""",
            re.IGNORECASE,
        )
        m_img = _find_line_in_doc(doc, img_re)
        if m_img:
            findings.append(
                _make_finding(
                    "FLX-003",
                    file_path,
                    m_img[0],
                    "Mutable image/chart tag (:latest/:main/:dev) detected without immutable @sha256: digest pinning.",
                    m_img[1],
                )
            )
        elif kind == "OCIRepository":
            ref = spec.get("ref")
            if isinstance(ref, dict):
                tag = str(ref.get("tag", ""))
                digest = str(ref.get("digest", ""))
                if tag and not digest:
                    loc = _find_line_in_doc(doc, re.compile(r"""\btag\s*:"""))
                    findings.append(
                        _make_finding(
                            "FLX-003",
                            file_path,
                            loc[0] if loc else doc.start_line,
                            f"OCIRepository uses mutable tag '{tag}' without pinning ref.digest (sha256:...).",
                            loc[1] if loc else f"tag: {tag}",
                        )
                    )

        # FLX-004: Plaintext http:// or insecure: true in GitOps source repos
        if kind in {"HelmRepository", "OCIRepository", "GitRepository"} or "repository" in doc.raw_text.lower():
            url = str(spec.get("url", ""))
            insecure = spec.get("insecure") is True
            if url.lower().startswith("http://") or insecure:
                loc = _find_line_in_doc(doc, re.compile(r"""url\s*:\s*["']?http://|\binsecure\s*:\s*true""", re.IGNORECASE))
                findings.append(
                    _make_finding(
                        "FLX-004",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        "GitOps repository source uses plaintext http:// URL or sets insecure: true.",
                        loc[1] if loc else url or "insecure: true",
                    )
                )

        # FLX-005: Flux Kustomization spec.force: true or spec.prune: false
        if _is_flux_kustomization(doc):
            if spec.get("force") is True:
                loc = _find_line_in_doc(doc, re.compile(r"""\bforce\s*:\s*true""", re.IGNORECASE))
                findings.append(
                    _make_finding(
                        "FLX-005",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        "Flux Kustomization enables destructive spec.force: true override.",
                        loc[1] if loc else "force: true",
                    )
                )
            if spec.get("prune") is False:
                loc = _find_line_in_doc(doc, re.compile(r"""\bprune\s*:\s*false""", re.IGNORECASE))
                findings.append(
                    _make_finding(
                        "FLX-005",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        "Flux Kustomization disables spec.prune: false, allowing orphaned resources to persist.",
                        loc[1] if loc else "prune: false",
                    )
                )

        # FLX-006: Kustomize remote base pointing to unpinned main/master/HEAD
        unpinned_ref_re = re.compile(r"""(?:https://|git::|ssh://|github\.com/)[^\s"']*\?ref=(?:main|master|HEAD|develop)\b""")
        m_ref = _find_line_in_doc(doc, unpinned_ref_re)
        if m_ref:
            findings.append(
                _make_finding(
                    "FLX-006",
                    file_path,
                    m_ref[0],
                    "Kustomize remote base references mutable branch (?ref=main/master/HEAD) instead of a 40-char commit SHA.",
                    m_ref[1],
                )
            )

        # FLX-007: Disabled container securityContext
        bad_sec_re = re.compile(
            r"""\b(?:privileged\s*:\s*true|runAsNonRoot\s*:\s*false|allowPrivilegeEscalation\s*:\s*true|readOnlyRootFilesystem\s*:\s*false|runAsUser\s*:\s*0\b)""",
            re.IGNORECASE,
        )
        m_sec = _find_line_in_doc(doc, bad_sec_re)
        if m_sec:
            findings.append(
                _make_finding(
                    "FLX-007",
                    file_path,
                    m_sec[0],
                    "Workload or Helm values weakens container securityContext (privileged/root/escalation/writable rootfs).",
                    m_sec[1],
                )
            )

        # FLX-008: Plaintext secrets in values.yaml, Secret, or secretGenerator without SOPS
        is_sops = "sops" in doc.data or bool(re.search(r"""ENC\[AES256_GCM,""", doc.raw_text))
        if not is_sops:
            if kind == "Secret" and ("stringData" in doc.data or "data" in doc.data):
                findings.append(
                    _make_finding(
                        "FLX-008",
                        file_path,
                        doc.start_line,
                        "Unencrypted Kubernetes Secret manifest committed to GitOps without SOPS/SealedSecret encryption.",
                        f"kind: Secret ({meta.get('name', 'unnamed')})",
                    )
                )
            elif _is_kustomize_config(doc) and "secretGenerator" in doc.data:
                loc = _find_line_in_doc(doc, re.compile(r"""secretGenerator\s*:"""))
                findings.append(
                    _make_finding(
                        "FLX-008",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        "Kustomize secretGenerator embeds plaintext secret literals in GitOps repository.",
                        loc[1] if loc else "secretGenerator:",
                    )
                )
            else:
                secret_val_re = re.compile(
                    r"""\b(?:dbPassword|databasePassword|apiKey|clientSecret|jwtSecret|signingKey|privateKey|awsSecretAccessKey|webhookSecret)\s*:\s*["']?(?!\$\{)(?!<)(?!ENC\[)([A-Za-z0-9_/+=-]{8,})["']?"""
                )
                m_sv = _find_line_in_doc(doc, secret_val_re)
                if m_sv:
                    findings.append(
                        _make_finding(
                            "FLX-008",
                            file_path,
                            m_sv[0],
                            "Plaintext secret value detected in Helm values or GitOps manifest without SOPS encryption.",
                            m_sv[1],
                        )
                    )

        # FLX-009: Cross-namespace sourceRef escalation
        source_ref = spec.get("sourceRef")
        if isinstance(source_ref, dict):
            ref_ns = str(source_ref.get("namespace", "")).strip()
            if ref_ns and ns and ref_ns != ns:
                loc = _find_line_in_doc(doc, re.compile(r"""\bnamespace\s*:"""))
                findings.append(
                    _make_finding(
                        "FLX-009",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        f"Cross-namespace sourceRef ('{ref_ns}') from tenant namespace '{ns}' risks cross-tenant source hijacking.",
                        f"namespace={ns} -> sourceRef.namespace={ref_ns}",
                    )
                )

        # FLX-010: HelmRelease missing remediation.retries / rollback safety or disabling CRD/OpenAPI validation
        if kind == "HelmRelease":
            disable_openapi = spec.get("disableOpenAPIValidation") is True or get_nested(
                spec, "upgrade", "disableOpenAPIValidation"
            ) is True
            crds_skip = str(get_nested(spec, "upgrade", "crds", default="")).lower() == "skip"
            upg_rem = get_nested(spec, "upgrade", "remediation")
            inst_rem = get_nested(spec, "install", "remediation")
            rem_retries = (
                get_nested(upg_rem, "retries") if isinstance(upg_rem, dict) else None
            ) or (get_nested(inst_rem, "retries") if isinstance(inst_rem, dict) else None)
            rem_last_false = (
                isinstance(upg_rem, dict) and upg_rem.get("remediateLastFailure") is False
            )
            if disable_openapi or crds_skip or rem_retries is None or rem_last_false:
                findings.append(
                    _make_finding(
                        "FLX-010",
                        file_path,
                        doc.start_line,
                        f"HelmRelease '{meta.get('name', 'unnamed')}' omits rollback remediation retries or disables OpenAPI/CRD validation.",
                        f"kind: HelmRelease ({meta.get('name', 'unnamed')})",
                    )
                )

        # FLX-011: Kustomize exec/alpha plugins arbitrary code execution
        exec_re = re.compile(
            r"""--enable-alpha-plugins|--enable-exec|\bexec\s*:\s*\{|\benableHelm\s*:\s*true|\bconfig\.kubernetes\.io/function\s*:""",
            re.IGNORECASE,
        )
        m_ex = _find_line_in_doc(doc, exec_re)
        if m_ex:
            findings.append(
                _make_finding(
                    "FLX-011",
                    file_path,
                    m_ex[0],
                    "Kustomize exec/alpha plugin or arbitrary KRM function execution enabled.",
                    m_ex[1],
                )
            )

        # FLX-012: ClusterRoleBinding cluster-admin or wildcard '*' RBAC
        if kind in {"ClusterRoleBinding", "RoleBinding"}:
            role_ref = doc.data.get("roleRef")
            if isinstance(role_ref, dict) and str(role_ref.get("name", "")) == "cluster-admin":
                loc = _find_line_in_doc(doc, re.compile(r"""cluster-admin"""))
                findings.append(
                    _make_finding(
                        "FLX-012",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        f"{kind} '{meta.get('name', 'unnamed')}' binds cluster-admin inside GitOps manifests.",
                        loc[1] if loc else "roleRef.name: cluster-admin",
                    )
                )
        if kind in {"ClusterRole", "Role"}:
            rules = doc.data.get("rules")
            if isinstance(rules, list):
                for r in rules:
                    if not isinstance(r, dict):
                        continue
                    verbs = r.get("verbs", [])
                    resources = r.get("resources", [])
                    if (isinstance(verbs, list) and "*" in verbs) or (isinstance(resources, list) and "*" in resources):
                        loc = _find_line_in_doc(doc, re.compile(r"""\*"""))
                        findings.append(
                            _make_finding(
                                "FLX-012",
                                file_path,
                                loc[0] if loc else doc.start_line,
                                f"{kind} '{meta.get('name', 'unnamed')}' grants wildcard '*' verbs or resources.",
                                loc[1] if loc else "rules: *",
                            )
                        )
                        break

        # FLX-013: Flux controller NetworkPolicy tracking & unrestricted 0.0.0.0/0 egress
        if kind == "Deployment" and str(meta.get("name", "")) in {
            "source-controller",
            "kustomize-controller",
            "helm-controller",
            "notification-controller",
        }:
            has_flux_controller_deploy = True
            flux_deploy_line = doc.start_line
        if kind == "NetworkPolicy":
            if ns == "flux-system" or "flux" in str(meta.get("name", "")).lower():
                if re.search(r"""cidr\s*:\s*["']?0\.0\.0\.0/0["']?""", doc.raw_text):
                    loc = _find_line_in_doc(doc, re.compile(r"""0\.0\.0\.0/0"""))
                    findings.append(
                        _make_finding(
                            "FLX-013",
                            file_path,
                            loc[0] if loc else doc.start_line,
                            "Flux controller NetworkPolicy allows unrestricted 0.0.0.0/0 egress.",
                            loc[1] if loc else "0.0.0.0/0",
                        )
                    )
                else:
                    has_default_deny_netpol = True

        # FLX-014: Unauthenticated Flux webhook Receiver
        if kind == "Receiver" and "notification.toolkit.fluxcd.io" in api:
            sec_ref = spec.get("secretRef")
            if not isinstance(sec_ref, dict) or not sec_ref.get("name"):
                findings.append(
                    _make_finding(
                        "FLX-014",
                        file_path,
                        doc.start_line,
                        f"Flux webhook Receiver '{meta.get('name', 'unnamed')}' omits spec.secretRef HMAC validation token.",
                        f"kind: Receiver ({meta.get('name', 'unnamed')})",
                    )
                )
        elif re.search(r"""webhook-receiver|notification\.toolkit\.fluxcd\.io""", doc.raw_text) and re.search(
            r"""http://""", doc.raw_text
        ):
            loc = _find_line_in_doc(doc, re.compile(r"""http://"""))
            findings.append(
                _make_finding(
                    "FLX-014",
                    file_path,
                    loc[0] if loc else doc.start_line,
                    "Flux webhook Receiver endpoint exposed over unencrypted http://.",
                    loc[1] if loc else "http://",
                )
            )

        # FLX-015: Unsigned ImageUpdateAutomation commit or unconstrained ImagePolicy
        if kind == "ImageUpdateAutomation" and "image.toolkit.fluxcd.io" in api:
            signing_key = get_nested(spec, "git", "commit", "signingKey")
            if not isinstance(signing_key, dict) or not signing_key.get("secretRef"):
                findings.append(
                    _make_finding(
                        "FLX-015",
                        file_path,
                        doc.start_line,
                        f"ImageUpdateAutomation '{meta.get('name', 'unnamed')}' omits spec.git.commit.signingKey for signed Git commits.",
                        f"kind: ImageUpdateAutomation ({meta.get('name', 'unnamed')})",
                    )
                )
        if kind == "ImagePolicy" and "image.toolkit.fluxcd.io" in api:
            semver_range = str(get_nested(spec, "policy", "semver", "range", default=""))
            if semver_range in {"*", ">=0.0.0", "x", "X"}:
                loc = _find_line_in_doc(doc, re.compile(r"""range\s*:"""))
                findings.append(
                    _make_finding(
                        "FLX-015",
                        file_path,
                        loc[0] if loc else doc.start_line,
                        f"ImagePolicy '{meta.get('name', 'unnamed')}' uses overly permissive semver range '{semver_range}'.",
                        loc[1] if loc else semver_range,
                    )
                )

    if has_flux_controller_deploy and not has_default_deny_netpol:
        findings.append(
            _make_finding(
                "FLX-013",
                file_path,
                flux_deploy_line,
                "Flux controller Deployment defined without companion default-deny NetworkPolicy in flux-system.",
                "flux-system NetworkPolicy missing",
            )
        )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Audit a single GitOps/Helm/Kustomize file on disk."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return audit_text(text, file_path=str(path))


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit a file or directory for FluxCD/Helm/Kustomize supply-chain issues."""
    root = Path(target)
    if root.is_file():
        return audit_file(root)
    if not root.is_dir():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    findings: list[Finding] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "__pycache__", "node_modules", ".venv"} for part in p.parts):
            continue
        if p.suffix.lower() not in ALLOWED_EXTENSIONS:
            continue
        findings.extend(audit_file(p))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III FluxCD/Helm/Kustomize GitOps Auditor (FLX-001..FLX-015 | LS-138 / tool_303)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity threshold to fail with exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    threshold = SEVERITY_RANK[args.fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": PILLAR_NAME,
            "target": str(args.target),
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "fail_on": args.fail_on,
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.cwe}) {f.file_path}:{f.line} - {f.message}")
        print(
            f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on}) -> "
            f"{'BLOCKED' if blocking else 'PASSED'}"
        )

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
