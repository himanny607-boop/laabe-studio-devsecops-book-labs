#!/usr/bin/env python3
"""
Book300 (300th Edition Commemorative Lab #103) Companion Module 3 --
Pod Security Admission (PSA Restricted) Engine, ValidatingAdmissionPolicy Evaluator,
RBAC Least-Privilege & Escalation Analyzer, and HMAC-SHA256 Tamper-Evident Security Audit Chain.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any


class PodSecurityAdmissionEngine:
    """Evaluates Pod specs against Kubernetes Pod Security Standards (Baseline & Restricted)."""

    DISALLOWED_CAPS = {"SYS_ADMIN", "NET_RAW", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_MODULE", "ALL"}

    def evaluate_pod(self, pod_spec: dict[str, Any], profile: str = "restricted") -> dict[str, Any]:
        violations: list[str] = []
        prof = profile.lower()
        if prof not in ("privileged", "baseline", "restricted"):
            return {"admitted": False, "profile": prof, "violations": ["UNKNOWN_PSA_PROFILE"]}
        if prof == "privileged":
            return {"admitted": True, "profile": prof, "violations": []}

        # Baseline controls
        for hf in ("hostNetwork", "hostPID", "hostIPC"):
            if pod_spec.get(hf, False):
                violations.append(f"BASELINE_FORBIDS_{hf.upper()}")
        for vol in pod_spec.get("volumes", []):
            if "hostPath" in vol:
                violations.append("BASELINE_FORBIDS_HOSTPATH")

        containers = pod_spec.get("containers") or []
        if not containers:
            violations.append("NO_CONTAINERS_DEFINED")

        pod_sc = pod_spec.get("securityContext") or {}
        for c in containers:
            cname = c.get("name", "unnamed")
            sc = c.get("securityContext") or {}
            if sc.get("privileged", False):
                violations.append(f"{cname}:PRIVILEGED_FORBIDDEN")
            adds = set(sc.get("capabilities_add") or [])
            if adds & self.DISALLOWED_CAPS:
                violations.append(f"{cname}:DISALLOWED_CAPABILITY_ADD")

            if prof == "restricted":
                if sc.get("allowPrivilegeEscalation", True) is not False:
                    violations.append(f"{cname}:ALLOW_PRIVILEGE_ESCALATION_MUST_BE_FALSE")
                run_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot", False))
                if run_non_root is not True:
                    violations.append(f"{cname}:RUN_AS_NON_ROOT_REQUIRED")
                uid = sc.get("runAsUser", pod_sc.get("runAsUser"))
                if uid == 0:
                    violations.append(f"{cname}:RUN_AS_UID_ZERO_FORBIDDEN")
                drops = set(sc.get("capabilities_drop") or [])
                if "ALL" not in drops:
                    violations.append(f"{cname}:MUST_DROP_ALL_CAPABILITIES")
                seccomp = sc.get("seccompProfile") or pod_sc.get("seccompProfile")
                if seccomp not in ("RuntimeDefault", "Localhost"):
                    violations.append(f"{cname}:SECCOMP_RUNTIMEDEFAULT_REQUIRED")
                if sc.get("readOnlyRootFilesystem") is not True:
                    violations.append(f"{cname}:READONLY_ROOT_FS_REQUIRED")

        return {"admitted": len(violations) == 0, "profile": prof, "violations": violations}


class ValidatingAdmissionPolicyEvaluator:
    """CEL-style ValidatingAdmissionPolicy & Cosign digest/registry admission gate."""

    DIGEST_RE = re.compile(r"^([a-z0-9.-]+)/([a-z0-9/_-]+)@sha256:([0-9a-f]{64})$")

    def __init__(self, allowed_registries: set[str], require_cosign_verified: bool = True) -> None:
        self.allowed_registries = set(allowed_registries)
        self.require_cosign_verified = require_cosign_verified

    def evaluate_workload(self, workload: dict[str, Any]) -> dict[str, Any]:
        denies: list[str] = []
        if workload.get("automountServiceAccountToken", True) is not False:
            denies.append("VAP001_AUTOMOUNT_SA_TOKEN_FORBIDDEN")
        labels = workload.get("labels") or {}
        for req_lbl in ("app.kubernetes.io/name", "owner", "tier"):
            if not labels.get(req_lbl):
                denies.append(f"VAP002_MISSING_LABEL_{req_lbl}")

        for c in workload.get("containers") or []:
            img = str(c.get("image", ""))
            m = self.DIGEST_RE.match(img)
            if not m:
                denies.append(f"VAP003_IMAGE_NOT_DIGEST_PINNED:{img}")
            elif m.group(1) not in self.allowed_registries:
                denies.append(f"VAP004_UNTRUSTED_REGISTRY:{m.group(1)}")
            if self.require_cosign_verified and not c.get("cosign_verified", False):
                denies.append(f"VAP005_UNSIGNED_IMAGE_BLOCKED:{c.get('name', 'container')}")
            res = c.get("resources") or {}
            if not (res.get("cpu_limit") and res.get("memory_limit")):
                denies.append(f"VAP006_MISSING_RESOURCE_LIMITS:{c.get('name', 'container')}")

        return {"admitted": len(denies) == 0, "denies": denies}


class RBACLeastPrivilegeAnalyzer:
    """Detects Kubernetes RBAC privilege-escalation paths (escalate, bind, impersonate, secrets, pods/exec)."""

    ESCALATION_VERBS = {"escalate", "bind", "impersonate", "*"}
    SENSITIVE_RESOURCES = {"secrets", "clusterroles", "clusterrolebindings", "pods/exec", "nodes/proxy", "serviceaccounts/token", "*"}

    def analyze_binding(self, subject: str, role_kind: str, role_name: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
        findings: list[str] = []
        if role_name == "cluster-admin":
            findings.append("CLUSTER_ADMIN_BINDING_CRITICAL")
        if role_kind == "ClusterRole" and subject.startswith("system:serviceaccount:"):
            findings.append("WORKLOAD_SA_BOUND_TO_CLUSTERROLE")

        for rule in rules:
            verbs = set(rule.get("verbs") or [])
            resources = set(rule.get("resources") or [])
            if "*" in verbs:
                findings.append("WILDCARD_RBAC_VERBS")
            if "*" in resources:
                findings.append("WILDCARD_RBAC_RESOURCES")
            if verbs & self.ESCALATION_VERBS - {"*"}:
                findings.append("RBAC_PRIVILEGE_ESCALATION_VERB")
            if "secrets" in resources and (verbs & {"get", "list", "watch", "*"}):
                findings.append("BROAD_SECRETS_READ_ACCESS")
            if "pods/exec" in resources and (verbs & {"create", "*"}):
                findings.append("PODS_EXEC_SHELL_ACCESS")
            if "nodes/proxy" in resources:
                findings.append("KUBELET_NODES_PROXY_ACCESS")

        risk_level = "CRITICAL" if any(
            k in findings for k in ("CLUSTER_ADMIN_BINDING_CRITICAL", "WILDCARD_RBAC_VERBS", "WILDCARD_RBAC_RESOURCES", "RBAC_PRIVILEGE_ESCALATION_VERB")
        ) else ("HIGH" if findings else "LOW")
        return {
            "subject": subject,
            "compliant": len(findings) == 0,
            "risk_level": risk_level,
            "findings": sorted(set(findings)),
        }


class K8sSecurityAuditChain:
    """Tamper-evident HMAC-SHA256 governance ledger for admission, mTLS, and RBAC events."""

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be >= 16 bytes")
        self._key = signing_key
        self._entries: list[dict[str, Any]] = []

    def append(self, event_type: str, cluster: str, payload: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "event_type": event_type,
            "cluster": cluster,
            "timestamp": timestamp,
            "payload": payload,
            "prev_hmac": prev,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["entry_hmac"] = sig
        self._entries.append(rec)
        return rec

    def verify(self) -> tuple[bool, str]:
        prev = "0" * 64
        for idx, rec in enumerate(self._entries, 1):
            if rec.get("seq") != idx:
                return False, f"SEQ_MISMATCH_{idx}"
            if rec.get("prev_hmac") != prev:
                return False, f"PREV_HASH_BROKEN_{idx}"
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(rec.get("entry_hmac", "")), expected):
                return False, f"HMAC_TAMPERED_{idx}"
            prev = expected
        return True, f"VERIFIED_{len(self._entries)}_ENTRIES"
