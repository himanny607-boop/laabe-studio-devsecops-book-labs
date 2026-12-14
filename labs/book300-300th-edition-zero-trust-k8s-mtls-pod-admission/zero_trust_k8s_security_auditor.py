#!/usr/bin/env python3
"""
Book300 (300th Edition Commemorative Lab #103) Companion Module 1 --
Static Zero-Trust Kubernetes Security, mTLS & Pod Admission Auditor.
18 deterministic audit rules (K8S001-K8S018), 0-100 readiness scorecard (A-F + CI release gate),
and OASIS SARIF 2.1.0 report exporter. Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    line: int
    remediation: str
    cwe: str = "CWE-250"


RULES_META: dict[str, dict[str, str]] = {
    "K8S001": {
        "severity": "CRITICAL",
        "title": "Privileged Container or Privilege Escalation Enabled",
        "cwe": "CWE-250",
        "remediation": "Set privileged: false and allowPrivilegeEscalation: false on every container.",
    },
    "K8S002": {
        "severity": "CRITICAL",
        "title": "Container Running as Root (runAsNonRoot Missing or UID 0)",
        "cwe": "CWE-250",
        "remediation": "Set runAsNonRoot: true and explicit non-zero runAsUser (>= 10000).",
    },
    "K8S003": {
        "severity": "HIGH",
        "title": "Writable Root Filesystem in Workload Container",
        "cwe": "CWE-732",
        "remediation": "Set readOnlyRootFilesystem: true and mount bounded emptyDir tmp volumes where needed.",
    },
    "K8S004": {
        "severity": "CRITICAL",
        "title": "Linux Capabilities Not Dropped to ALL or Dangerous Capability Added",
        "cwe": "CWE-250",
        "remediation": "Drop ALL Linux capabilities and forbid NET_RAW, SYS_ADMIN, SYS_PTRACE, and DAC_OVERRIDE.",
    },
    "K8S005": {
        "severity": "CRITICAL",
        "title": "Host Namespace Sharing (hostNetwork, hostPID, or hostIPC Enabled)",
        "cwe": "CWE-284",
        "remediation": "Disable hostNetwork, hostPID, and hostIPC across application workloads.",
    },
    "K8S006": {
        "severity": "CRITICAL",
        "title": "Dangerous HostPath Volume Mount (Docker/Containerd Socket or /etc)",
        "cwe": "CWE-732",
        "remediation": "Eliminate hostPath mounts, especially /var/run/docker.sock, /run/containerd, /, and /etc.",
    },
    "K8S007": {
        "severity": "HIGH",
        "title": "Missing Seccomp RuntimeDefault or Localhost Profile",
        "cwe": "CWE-693",
        "remediation": "Enforce seccompProfile.type: RuntimeDefault (or audited Localhost profile) on every pod.",
    },
    "K8S008": {
        "severity": "HIGH",
        "title": "Unpinned Mutable Container Image Tag (:latest) Without Digest Pin",
        "cwe": "CWE-829",
        "remediation": "Pin container images by immutable @sha256:<64-hex> digest from an allowlisted registry.",
    },
    "K8S009": {
        "severity": "HIGH",
        "title": "Automounted ServiceAccount Token Enabled Unnecessarily",
        "cwe": "CWE-287",
        "remediation": "Set automountServiceAccountToken: false unless the workload explicitly calls the Kubernetes API.",
    },
    "K8S010": {
        "severity": "CRITICAL",
        "title": "Cluster-Admin or Wildcard RBAC Verbs/Resources Bound to Workload",
        "cwe": "CWE-269",
        "remediation": "Bind namespace-scoped Roles with minimal verbs; ban cluster-admin and wildcard '*' verbs/resources.",
    },
    "K8S011": {
        "severity": "CRITICAL",
        "title": "Missing Default-Deny Ingress & Egress NetworkPolicy",
        "cwe": "CWE-284",
        "remediation": "Deploy default-deny Ingress and Egress NetworkPolicies in every namespace with explicit allowlists.",
    },
    "K8S012": {
        "severity": "CRITICAL",
        "title": "Service Mesh mTLS Not Enforced in STRICT Mode (PERMISSIVE/DISABLE)",
        "cwe": "CWE-319",
        "remediation": "Configure PeerAuthentication mtls.mode: STRICT with TLS 1.3 and SPIFFE workload identities.",
    },
    "K8S013": {
        "severity": "HIGH",
        "title": "Namespace Pod Security Admission (PSA) Not Set to Restricted Enforce",
        "cwe": "CWE-693",
        "remediation": "Label production namespaces pod-security.kubernetes.io/enforce: restricted.",
    },
    "K8S014": {
        "severity": "HIGH",
        "title": "Missing ValidatingAdmissionPolicy / Kyverno Fail-Closed Enforcement",
        "cwe": "CWE-693",
        "remediation": "Configure failurePolicy: Fail and validationActions: [Deny] on admission guardrails.",
    },
    "K8S015": {
        "severity": "MEDIUM",
        "title": "Missing CPU/Memory Requests & Limits (Noisy-Neighbor / Fork-Bomb Risk)",
        "cwe": "CWE-770",
        "remediation": "Define explicit cpu and memory requests and limits on every container.",
    },
    "K8S016": {
        "severity": "CRITICAL",
        "title": "Plaintext Secret or Hardcoded Credential in Pod Env / ConfigMap",
        "cwe": "CWE-798",
        "remediation": "Inject secrets via CSI Secrets Store / KMS envelope encryption; ban literal env credentials.",
    },
    "K8S017": {
        "severity": "HIGH",
        "title": "etcd Encryption-at-Rest or KMS v2 Provider Not Enabled",
        "cwe": "CWE-311",
        "remediation": "Enable etcd_encryption_at_rest: true using KMS v2 envelope encryption for Secrets.",
    },
    "K8S018": {
        "severity": "HIGH",
        "title": "SPIFFE Short-Lived SVID Rotation TTL Exceeds 24 Hours or Audit Logs Off",
        "cwe": "CWE-613",
        "remediation": "Keep SPIFFE X.509 SVID TTL <= 1h-24h and enforce Kubernetes API audit logging.",
    },
}

SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def hardened_reference_manifest() -> str:
    """Return a hardened 2027 Zero-Trust Kubernetes reference manifest passing all 18 rules."""
    return """# Hardened 2027 Zero-Trust Kubernetes 300th-Edition Reference Manifest (Zero Findings)
apiVersion: v1
kind: Namespace
metadata:
  name: payments-prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default-strict-mtls
  namespace: payments-prod
spec:
  mtls:
    mode: STRICT
  min_tls_version: "1.3"
  spiffe_trust_domain: "prod.laabe.internal"
  svid_ttl_hours: 1
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments-prod
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: enforce-zero-trust-pods
spec:
  failurePolicy: Fail
  validationActions: ["Deny"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: payments-reader
  namespace: payments-prod
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: payments-prod
spec:
  template:
    spec:
      automountServiceAccountToken: false
      hostNetwork: false
      hostPID: false
      hostIPC: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: ghcr.io/laabe-prod/payments-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "250m"
              memory: "256Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
          env:
            - name: DB_TOKEN
              valueFrom:
                secretKeyRef:
                  name: csi-kms-db-secret
                  key: token
control_plane_security:
  etcd_encryption_at_rest: true
  kms_v2_enabled: true
  api_audit_logging: true
"""


def _find_line(text: str, pattern: str, flags: int = re.IGNORECASE) -> int:
    m = re.search(pattern, text, flags)
    if not m:
        return 1
    return text.count("\n", 0, m.start()) + 1


def _add(findings: list[AuditFinding], rule_id: str, message: str, line: int) -> None:
    meta = RULES_META[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=message,
            line=max(1, line),
            remediation=meta["remediation"],
            cwe=meta["cwe"],
        )
    )


def audit_k8s_manifest(manifest_text: str, source_path: str = "deploy.yaml") -> list[AuditFinding]:
    """Run all 18 deterministic Zero-Trust Kubernetes security rules against YAML manifest text."""
    findings: list[AuditFinding] = []
    text = manifest_text or ""
    low = text.lower()

    # K8S001: privileged / allowPrivilegeEscalation
    if (
        re.search(r"\bprivileged\s*:\s*true\b", low)
        or re.search(r"\ballowprivilegeescalation\s*:\s*true\b", low)
        or "allowprivilegeescalation: false" not in low
    ):
        _add(findings, "K8S001", f"{source_path}: Privileged mode or allowPrivilegeEscalation is not locked to false.", _find_line(text, r"privileged|allowPrivilegeEscalation"))

    # K8S002: runAsNonRoot / runAsUser
    m_uid = re.search(r"\brunasuser\s*:\s*(\d+)", low)
    if re.search(r"\brunasnonroot\s*:\s*false\b", low) or "runasnonroot: true" not in low or (m_uid and int(m_uid.group(1)) == 0):
        _add(findings, "K8S002", f"{source_path}: Container missing runAsNonRoot: true or configured with root UID 0.", _find_line(text, r"runAsNonRoot|runAsUser"))

    # K8S003: readOnlyRootFilesystem
    if re.search(r"\breadonlyrootfilesystem\s*:\s*false\b", low) or "readonlyrootfilesystem: true" not in low:
        _add(findings, "K8S003", f"{source_path}: Container missing readOnlyRootFilesystem: true.", _find_line(text, r"readOnlyRootFilesystem"))

    # K8S004: capabilities drop ALL & no dangerous adds
    dangerous_cap = re.search(r"\b(?:sys_admin|sys_ptrace|net_raw|dac_override|sys_module)\b", low)
    if dangerous_cap or not re.search(r'drop\s*:\s*\[\s*["\']?all["\']?\s*\]', low):
        _add(findings, "K8S004", f"{source_path}: Capabilities not dropped to ALL or dangerous Linux capability added.", _find_line(text, r"capabilities|sys_admin|net_raw"))

    # K8S005: hostNetwork / hostPID / hostIPC
    if re.search(r"\b(?:hostnetwork|hostpid|hostipc)\s*:\s*true\b", low):
        _add(findings, "K8S005", f"{source_path}: Host namespace sharing (hostNetwork/hostPID/hostIPC) enabled.", _find_line(text, r"hostNetwork|hostPID|hostIPC"))

    # K8S006: hostPath dangerous mounts
    if re.search(r"\bhostpath\s*:", low) or re.search(r"/var/run/docker\.sock|/run/containerd", low):
        _add(findings, "K8S006", f"{source_path}: Dangerous hostPath or container runtime socket mount detected.", _find_line(text, r"hostPath|docker\.sock|containerd"))

    # K8S007: seccompProfile
    if not re.search(r"seccompprofile\s*:", low) or not re.search(r"\btype\s*:\s*(?:runtimedefault|localhost)\b", low):
        _add(findings, "K8S007", f"{source_path}: Missing seccompProfile RuntimeDefault or Localhost.", _find_line(text, r"seccompProfile"))

    # K8S008: immutable @sha256 image digest
    if re.search(r"image\s*:\s*[^\s]+:latest\b", low) or not re.search(r"image\s*:\s*[^\s]+@sha256:[0-9a-f]{64}\b", low):
        _add(findings, "K8S008", f"{source_path}: Container image uses :latest or lacks immutable @sha256 digest pin.", _find_line(text, r"image\s*:"))

    # K8S009: automountServiceAccountToken
    if re.search(r"\bautomountserviceaccounttoken\s*:\s*true\b", low) or "automountserviceaccounttoken: false" not in low:
        _add(findings, "K8S009", f"{source_path}: automountServiceAccountToken must be explicitly set to false.", _find_line(text, r"automountServiceAccountToken"))

    # K8S010: RBAC cluster-admin / wildcards
    if (
        "cluster-admin" in low
        or re.search(r'verbs\s*:\s*\[[^\]]*["\']\*["\']', low)
        or re.search(r'resources\s*:\s*\[[^\]]*["\']\*["\']', low)
    ):
        _add(findings, "K8S010", f"{source_path}: Over-privileged RBAC cluster-admin binding or wildcard '*' verbs/resources.", _find_line(text, r"cluster-admin|verbs|resources"))

    # K8S011: Default-deny Ingress & Egress NetworkPolicy
    has_np = "kind: networkpolicy" in low and "ingress" in low and "egress" in low
    if not has_np:
        _add(findings, "K8S011", f"{source_path}: Missing default-deny NetworkPolicy covering both Ingress and Egress.", _find_line(text, r"NetworkPolicy"))

    # K8S012: mTLS STRICT mode
    if re.search(r"\bmode\s*:\s*(?:permissive|disable|unset)\b", low) or not re.search(r"\bmode\s*:\s*strict\b", low):
        _add(findings, "K8S012", f"{source_path}: Service mesh PeerAuthentication mTLS mode is not STRICT.", _find_line(text, r"mtls|mode"))

    # K8S013: PSA enforce restricted
    if not re.search(r"pod-security\.kubernetes\.io/enforce\s*:\s*restricted\b", low):
        _add(findings, "K8S013", f"{source_path}: Namespace missing pod-security.kubernetes.io/enforce: restricted.", _find_line(text, r"pod-security"))

    # K8S014: ValidatingAdmissionPolicy failurePolicy: Fail
    if re.search(r"\bfailurepolicy\s*:\s*ignore\b", low) or not re.search(r"\bfailurepolicy\s*:\s*fail\b", low):
        _add(findings, "K8S014", f"{source_path}: ValidatingAdmissionPolicy missing fail-closed failurePolicy: Fail.", _find_line(text, r"failurePolicy"))

    # K8S015: CPU/Memory requests and limits
    if not ("requests:" in low and "limits:" in low and "cpu:" in low and "memory:" in low):
        _add(findings, "K8S015", f"{source_path}: Missing container CPU/memory requests and limits.", _find_line(text, r"resources"))

    # K8S016: Plaintext env credentials
    secret_pats = [
        r"AKIA[0-9A-Z]{16}",
        r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
        r"value\s*:\s*[\"'](?:sk-|ghp_|Bearer |supersecret|prod_password)[^\"']{6,}[\"']",
    ]
    for pat in secret_pats:
        if re.search(pat, text):
            _add(findings, "K8S016", f"{source_path}: Plaintext secret or private key detected inside manifest.", _find_line(text, pat, 0))
            break

    # K8S017: etcd encryption at rest & KMS v2
    if (
        re.search(r"\betcd_encryption_at_rest\s*:\s*false\b", low)
        or "etcd_encryption_at_rest: true" not in low
        or "kms_v2_enabled: true" not in low
    ):
        _add(findings, "K8S017", f"{source_path}: Control plane etcd encryption-at-rest or KMS v2 provider not enabled.", _find_line(text, r"etcd_encryption_at_rest"))

    # K8S018: SPIFFE SVID TTL <= 24h & API audit logging
    m_ttl = re.search(r"\bsvid_ttl_hours\s*:\s*(\d+)", low)
    if (
        not m_ttl
        or int(m_ttl.group(1)) <= 0
        or int(m_ttl.group(1)) > 24
        or re.search(r"\bapi_audit_logging\s*:\s*false\b", low)
        or "api_audit_logging: true" not in low
    ):
        _add(findings, "K8S018", f"{source_path}: SPIFFE SVID TTL > 24h or Kubernetes API audit logging disabled.", _find_line(text, r"svid_ttl_hours|api_audit_logging"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 Zero-Trust Kubernetes readiness score, letter grade, and CI release gate."""
    deductions = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    score = max(0, 100 - deductions)
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    if score >= 95 and by_sev["CRITICAL"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    release_blocked = by_sev["CRITICAL"] > 0 or by_sev["HIGH"] >= 3 or score < 80
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": by_sev,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "deploy.yaml") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    rules_list = []
    for rid in sorted(RULES_META.keys()):
        meta = RULES_META[rid]
        rules_list.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"], "cwe": meta["cwe"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Laabe-ZeroTrust-K8s-300th-Auditor",
                        "version": "2.20.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
