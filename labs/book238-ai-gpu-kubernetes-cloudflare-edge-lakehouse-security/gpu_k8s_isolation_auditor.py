#!/usr/bin/env python3
"""Pillar I: AI GPU & Multi-Tenant Kubernetes Isolation Auditor (GPU-001..GPU-018).

Zero-dependency Python 3.11+ static security auditor for multi-tenant AI GPU
Kubernetes workloads, NVIDIA MIG/DRA isolation, NCCL/RDMA fabrics, Confidential
Computing TEEs, inference serving pods (vLLM/Triton/TGI/Ray Serve), DCGM
telemetry, and SafeTensors weight verification.

Includes `calculate_gpu_dow_exposure(...)` for VRAM/MIG/HPA Denial-of-Wallet
financial blast-radius modeling aligned with LS-143 ($129) and tool_317/tool_318.

Runtime purity: 100% Python 3.11+ standard library, safe for
`PYTHONDONTWRITEBYTECODE=1 python3 -B`.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


PILLAR_ID = "gpu_k8s"
TOOL_NAME = "GpuK8sIsolationAuditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

INFERENCE_PORTS: frozenset[int] = frozenset({8000, 8001, 8002, 8265})
DANGEROUS_GPU_HOST_PATHS: tuple[str, ...] = (
    "/dev/nvidia",
    "/dev/nvidiactl",
    "/dev/nvidia-uvm",
    "/dev/dri",
    "/usr/local/cuda",
    "/run/nvidia",
)
DANGEROUS_CAPS: frozenset[str] = frozenset(
    {
        "SYS_ADMIN",
        "CAP_SYS_ADMIN",
        "IPC_LOCK",
        "CAP_IPC_LOCK",
        "SYS_PTRACE",
        "CAP_SYS_PTRACE",
        "ALL",
    }
)
SENSITIVE_MODEL_MOUNT_TOKENS: tuple[str, ...] = (
    "model",
    "weight",
    "lora",
    "adapter",
    "checkpoint",
    "hf-cache",
    "safetensor",
)
INFERENCE_ENGINE_TOKENS: tuple[str, ...] = (
    "vllm",
    "triton",
    "tgi",
    "text-generation-inference",
    "ray-serve",
    "rayserve",
    "sglang",
    "nim",
)
UNSAFE_WEIGHT_FORMATS: frozenset[str] = frozenset(
    {"pt", "pth", "bin", "pickle", "pkl", "ckpt", "joblib"}
)
SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

GPU_SKU_CATALOG: dict[str, dict[str, float]] = {
    "H100-80GB": {"hourly_rate_usd": 3.49, "vram_gb": 80.0, "max_mig_slices": 7.0},
    "H200-141GB": {"hourly_rate_usd": 4.49, "vram_gb": 141.0, "max_mig_slices": 7.0},
    "B200-192GB": {"hourly_rate_usd": 6.25, "vram_gb": 192.0, "max_mig_slices": 7.0},
    "A100-80GB": {"hourly_rate_usd": 2.21, "vram_gb": 80.0, "max_mig_slices": 7.0},
    "L40S-48GB": {"hourly_rate_usd": 1.45, "vram_gb": 48.0, "max_mig_slices": 1.0},
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "GPU-001": {
        "rule_id": "GPU-001",
        "name": "PrivilegedGpuContainerTakeover",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": "CWE-250",
        "short_description": "Privileged GPU container (securityContext.privileged: true) grants host PCIe/NVLink takeover.",
        "remediation": "Set securityContext.privileged: false and rely on NVIDIA Device Plugin or DRA for scoped GPU allocation.",
        "frameworks": ["CIS Kubernetes 5.2.1", "NIST AI RMF", "SOC 2 CC6.1"],
    },
    "GPU-002": {
        "rule_id": "GPU-002",
        "name": "SharedHostIpcPidCudaSniffing",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cwe": "CWE-668",
        "short_description": "Shared hostIPC or hostPID namespaces enable cross-tenant CUDA IPC memory sniffing.",
        "remediation": "Set spec.hostIPC: false and spec.hostPID: false; use isolated pod-scoped /dev/shm mounts.",
        "frameworks": ["CIS Kubernetes 5.2.2", "CIS Kubernetes 5.2.3", "ISO 27001 A.8.20"],
    },
    "GPU-003": {
        "rule_id": "GPU-003",
        "name": "UnisolatedGpuTimeSlicingOrMpsWithoutMig",
        "severity": "HIGH",
        "cvss": 8.4,
        "cwe": "CWE-668",
        "short_description": "Multi-tenant GPU time-slicing or CUDA MPS used without hardware NVIDIA MIG isolation.",
        "remediation": "Enable NVIDIA MIG (mig.strategy: single or mixed) and assign dedicated nvidia.com/mig-* profiles per tenant.",
        "frameworks": ["NIST AI RMF", "ISO 27001 A.8.22", "EU AI Act Art.15"],
    },
    "GPU-004": {
        "rule_id": "GPU-004",
        "name": "DangerousNvidiaHostPathMount",
        "severity": "CRITICAL",
        "cvss": 9.3,
        "cwe": "CWE-552",
        "short_description": "Direct /dev/nvidia* or /usr/local/cuda hostPath volume mount bypasses NVIDIA Device Plugin/DRA.",
        "remediation": "Remove raw /dev/nvidia* and /usr/local/cuda hostPath mounts; allocate GPUs strictly via Device Plugin or DRA.",
        "frameworks": ["CIS Kubernetes 5.1.5", "SOC 2 CC6.6", "NIST SP 800-190"],
    },
    "GPU-005": {
        "rule_id": "GPU-005",
        "name": "CleartextNcclRdmaCollectiveTransport",
        "severity": "HIGH",
        "cvss": 8.1,
        "cwe": "CWE-319",
        "short_description": "Cleartext NCCL/RDMA/RoCEv2 inter-node collective transport lacks TLS/IPsec or GPU fabric NetworkPolicy.",
        "remediation": "Enforce WireGuard/IPsec or TLS encryption on NCCL/RoCEv2 fabrics and isolate collective ports with Kubernetes NetworkPolicies.",
        "frameworks": ["SOC 2 CC6.7", "ISO 27001 A.8.24", "NIST AI RMF"],
    },
    "GPU-006": {
        "rule_id": "GPU-006",
        "name": "MissingConfidentialComputingTeeAttestation",
        "severity": "HIGH",
        "cvss": 7.8,
        "cwe": "CWE-311",
        "short_description": "Regulated or sovereign model weights run without NVIDIA Confidential Computing (CC-On) TEE attestation.",
        "remediation": "Schedule sovereign workloads onto H100/B200 CC-On nodes and verify remote GPU TEE attestation quotes before weight decryption.",
        "frameworks": ["EU AI Act Art.15", "ISO 27001 A.8.24", "NIST AI RMF"],
    },
    "GPU-007": {
        "rule_id": "GPU-007",
        "name": "WritableModelWeightOrLoraMount",
        "severity": "HIGH",
        "cvss": 8.2,
        "cwe": "CWE-732",
        "short_description": "Inference serving pod mounts model weights or LoRA adapter PVC as writable (readOnly: false).",
        "remediation": "Mount all model weights, checkpoints, and LoRA adapter PVCs with readOnly: true in inference containers.",
        "frameworks": ["OWASP LLM03", "SLSA v1.0", "SOC 2 CC6.1"],
    },
    "GPU-008": {
        "rule_id": "GPU-008",
        "name": "UnauthenticatedInferenceOrRayDashboardPort",
        "severity": "CRITICAL",
        "cvss": 9.2,
        "cwe": "CWE-306",
        "short_description": "Triton, vLLM, or Ray Serve inference/dashboard port (8000/8001/8002/8265) exposed without mTLS or AuthZ.",
        "remediation": "Enforce service-mesh mTLS plus OIDC/API-key authentication on ports 8000, 8001, 8002, and 8265 and block cluster-wide unauthenticated access.",
        "frameworks": ["OWASP API2", "NIST SP 800-207", "SOC 2 CC6.1"],
    },
    "GPU-009": {
        "rule_id": "GPU-009",
        "name": "UncappedGpuQuotaOrHpaEconomicDos",
        "severity": "HIGH",
        "cvss": 8.0,
        "cwe": "CWE-770",
        "short_description": "Missing GPU ResourceQuota/LimitRange or uncapped GPU HPA maxReplicas enables Economic-DoS fleet exhaustion.",
        "remediation": "Configure namespace ResourceQuota (requests/limits.nvidia.com/gpu), LimitRange defaults, and bounded HPA maxReplicas.",
        "frameworks": ["OWASP API4", "FinOps Security", "SOC 2 A1.2"],
    },
    "GPU-010": {
        "rule_id": "GPU-010",
        "name": "OverPrivilegedGpuServiceAccount",
        "severity": "HIGH",
        "cvss": 8.6,
        "cwe": "CWE-269",
        "short_description": "GPU worker pod automounts an over-privileged ServiceAccount with pods/exec, secrets read, or wildcard RBAC.",
        "remediation": "Set automountServiceAccountToken: false unless required and bind least-privilege Roles without pods/exec or cluster secrets read.",
        "frameworks": ["CIS Kubernetes 5.1.6", "NIST SP 800-207", "SOC 2 CC6.3"],
    },
    "GPU-011": {
        "rule_id": "GPU-011",
        "name": "UnpinnedMutableGpuRuntimeImage",
        "severity": "MEDIUM",
        "cvss": 6.8,
        "cwe": "CWE-829",
        "short_description": "CUDA/PyTorch/vLLM container image uses mutable tag (:latest) or omits immutable @sha256 digest.",
        "remediation": "Pin all GPU runtime images to verified immutable @sha256:<64-hex> digests signed via Cosign.",
        "frameworks": ["SLSA v1.0", "NIST SSDF PW.4", "CIS Kubernetes 5.5.1"],
    },
    "GPU-012": {
        "rule_id": "GPU-012",
        "name": "MissingSeccompOrExcessiveLinuxCapabilities",
        "severity": "HIGH",
        "cvss": 7.9,
        "cwe": "CWE-250",
        "short_description": "GPU workload omits RuntimeDefault/Localhost seccomp profile or adds dangerous capabilities (SYS_ADMIN/IPC_LOCK/SYS_PTRACE).",
        "remediation": "Set seccompProfile.type: RuntimeDefault (or Localhost), drop ALL capabilities, and avoid CAP_SYS_ADMIN/CAP_IPC_LOCK/CAP_SYS_PTRACE.",
        "frameworks": ["CIS Kubernetes 5.2.9", "CIS Kubernetes 5.7.2", "NSA K8s Hardening"],
    },
    "GPU-013": {
        "rule_id": "GPU-013",
        "name": "MissingDraTenantIsolationOrSharedDeviceClass",
        "severity": "MEDIUM",
        "cvss": 6.9,
        "cwe": "CWE-668",
        "short_description": "Dynamic Resource Allocation (DRA) ResourceClaim lacks tenant isolation labels or shares DeviceClass across untrusted namespaces.",
        "remediation": "Label DRA ResourceClaims with tenant isolation selectors and restrict DeviceClass allocation to trusted tenant namespaces.",
        "frameworks": ["NIST SP 800-190", "ISO 27001 A.8.22", "SOC 2 CC6.6"],
    },
    "GPU-014": {
        "rule_id": "GPU-014",
        "name": "ExposedDcgmMetricsEndpoint",
        "severity": "MEDIUM",
        "cvss": 6.5,
        "cwe": "CWE-200",
        "short_description": "NVIDIA DCGM Exporter /metrics endpoint (port 9400) exposed cluster-wide without TLS or scrape allowlist.",
        "remediation": "Enable TLS client-cert auth on DCGM Exporter port 9400 and restrict ingress strictly to the Prometheus scraper NetworkPolicy.",
        "frameworks": ["CIS Kubernetes 5.3.2", "SOC 2 CC6.1", "ISO 27001 A.8.20"],
    },
    "GPU-015": {
        "rule_id": "GPU-015",
        "name": "UnencryptedNvmeCheckpointScratchStorage",
        "severity": "HIGH",
        "cvss": 7.5,
        "cwe": "CWE-311",
        "short_description": "Local NVMe scratch or checkpoint ephemeral volume for PII fine-tuning lacks LUKS/KMS encryption.",
        "remediation": "Enable LUKS2 or cloud KMS encryption for local NVMe ephemeral scratch volumes and wipe checkpoints on pod termination.",
        "frameworks": ["GDPR Art.32", "SOC 2 CC6.7", "ISO 27001 A.8.24"],
    },
    "GPU-016": {
        "rule_id": "GPU-016",
        "name": "UnconstrainedGpuTrainingPodEgress",
        "severity": "HIGH",
        "cvss": 8.3,
        "cwe": "CWE-284",
        "short_description": "GPU training pod permits unconstrained outbound egress (0.0.0.0/0), enabling weight exfiltration or rogue checkpoint pulls.",
        "remediation": "Apply default-deny egress Kubernetes NetworkPolicies allowing only approved internal Lakehouse/artifact registry CIDRs.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.6", "OWASP LLM03"],
    },
    "GPU-017": {
        "rule_id": "GPU-017",
        "name": "UnsafePickleModelWeightLoading",
        "severity": "CRITICAL",
        "cvss": 9.0,
        "cwe": "CWE-502",
        "short_description": "Unsafe pickle/PyTorch (.pt/.bin) weight loading allowed without safetensors enforcement and SHA-256 manifest verification.",
        "remediation": "Enforce safetensors format, disable pickle deserialization, and verify SHA-256 weight manifests prior to GPU VRAM load.",
        "frameworks": ["OWASP LLM03", "SLSA v1.0", "NIST AI RMF"],
    },
    "GPU-018": {
        "rule_id": "GPU-018",
        "name": "MissingGpuNodeTaintTolerationSeparation",
        "severity": "MEDIUM",
        "cvss": 6.4,
        "cwe": "CWE-284",
        "short_description": "Dedicated GPU nodes lack NoSchedule taints or untrusted general-purpose pods tolerate GPU node taints.",
        "remediation": "Apply nvidia.com/gpu=present:NoSchedule taints to dedicated H100/B200 nodes and strip GPU/wildcard tolerations from non-GPU pods.",
        "frameworks": ["CIS Kubernetes 5.7.1", "ISO 27001 A.8.22", "SOC 2 CC6.6"],
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic security finding."""

    rule_id: str
    pillar: str
    name: str
    severity: str
    cvss: float
    cwe: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str
    frameworks: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_fingerprint(rule_id: str, resource: str, file_path: str, evidence: str) -> str:
    payload = f"{rule_id}|{resource}|{file_path}|{evidence}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_ID,
        name=meta["name"],
        severity=meta["severity"],
        cvss=float(meta["cvss"]),
        cwe=meta["cwe"],
        resource=resource,
        file_path=file_path,
        line=max(1, int(line)),
        message=message,
        remediation=meta["remediation"],
        evidence=evidence,
        frameworks=list(meta["frameworks"]),
        fingerprint=_compute_fingerprint(rule_id, resource, file_path, evidence),
    )


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in {"~", "null", "Null", "NULL"}:
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    lower = val.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in inner.split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return out
    try:
        if "." in val:
            return float(val)
        return int(val)
    except ValueError:
        return val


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


def parse_yaml_subset(text: str) -> list[dict[str, Any]]:
    """Parse single- or multi-document YAML subset into Python dicts using stdlib only."""
    docs_raw = re.split(r"(?m)^---\s*$", text)
    results: list[dict[str, Any]] = []
    for raw_doc in docs_raw:
        lines: list[tuple[int, str]] = []
        for raw_line in raw_doc.splitlines():
            cleaned = _strip_yaml_comment(raw_line).rstrip()
            if not cleaned.strip():
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            lines.append((indent, cleaned.lstrip(" ")))
        if not lines:
            continue
        parsed, _ = _parse_yaml_block(lines, 0, lines[0][0])
        if isinstance(parsed, dict):
            results.append(parsed)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    results.append(item)
    return results


def _parse_yaml_block(lines: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(lines):
        return {}, idx
    is_list = lines[idx][1].startswith("- ") or lines[idx][1] == "-"
    if is_list:
        items: list[Any] = []
        while idx < len(lines):
            indent, content = lines[idx]
            if indent < base_indent:
                break
            if indent > base_indent:
                break
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > indent:
                    child, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    items.append(child)
                else:
                    items.append(None)
            elif ":" in rest and not rest.startswith(("'", '"', "[", "{")):
                key_part, val_part = rest.split(":", 1)
                key = str(_parse_yaml_scalar(key_part))
                val_s = val_part.strip()
                item_dict: dict[str, Any] = {}
                if val_s:
                    item_dict[key] = _parse_yaml_scalar(val_s)
                elif idx < len(lines) and lines[idx][0] > indent + 2:
                    item_dict[key], idx = _parse_yaml_block(lines, idx, lines[idx][0])
                else:
                    item_dict[key] = None
                while idx < len(lines) and lines[idx][0] > indent:
                    sub_indent, sub_content = lines[idx]
                    if sub_content.startswith("- "):
                        break
                    if ":" in sub_content:
                        sk, sv = sub_content.split(":", 1)
                        sk_clean = str(_parse_yaml_scalar(sk))
                        sv_s = sv.strip()
                        idx += 1
                        if sv_s:
                            item_dict[sk_clean] = _parse_yaml_scalar(sv_s)
                        elif idx < len(lines) and lines[idx][0] > sub_indent:
                            item_dict[sk_clean], idx = _parse_yaml_block(lines, idx, lines[idx][0])
                        else:
                            item_dict[sk_clean] = None
                    else:
                        idx += 1
                items.append(item_dict)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, idx

    mapping: dict[str, Any] = {}
    while idx < len(lines):
        indent, content = lines[idx]
        if indent < base_indent:
            break
        if indent > base_indent:
            idx += 1
            continue
        if ":" not in content:
            idx += 1
            continue
        key_part, val_part = content.split(":", 1)
        key = str(_parse_yaml_scalar(key_part))
        val_s = val_part.strip()
        idx += 1
        if val_s:
            mapping[key] = _parse_yaml_scalar(val_s)
        elif idx < len(lines) and lines[idx][0] > indent:
            mapping[key], idx = _parse_yaml_block(lines, idx, lines[idx][0])
        else:
            mapping[key] = None
    return mapping, idx


def _extract_pod_spec(doc: dict[str, Any]) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Return (resource_name, metadata, pod_spec) from a Pod or Workload manifest."""
    kind = str(doc.get("kind", "Workload"))
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name") or doc.get("name") or "unnamed-gpu-workload")
    ns = str(meta.get("namespace") or doc.get("namespace") or "default")
    resource = f"{kind}/{ns}/{name}"
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    template = spec.get("template")
    if isinstance(template, dict) and isinstance(template.get("spec"), dict):
        pod_spec = template["spec"]
        tmpl_meta = template.get("metadata") if isinstance(template.get("metadata"), dict) else {}
        merged_meta = dict(meta)
        labels = dict(meta.get("labels", {}) if isinstance(meta.get("labels"), dict) else {})
        if isinstance(tmpl_meta.get("labels"), dict):
            labels.update(tmpl_meta["labels"])
        merged_meta["labels"] = labels
        return resource, merged_meta, pod_spec
    if "containers" in spec or "volumes" in spec or "hostIPC" in spec or "hostPID" in spec:
        return resource, meta, spec
    if "containers" in doc:
        return resource, meta, doc
    return resource, meta, {}


def _is_inference_workload(resource: str, meta: dict[str, Any], pod_spec: dict[str, Any], doc: dict[str, Any]) -> bool:
    role = str(doc.get("role") or meta.get("labels", {}).get("workload-role", "") or "").lower()
    if role in {"inference", "serving"}:
        return True
    lower_res = resource.lower()
    if any(tok in lower_res for tok in INFERENCE_ENGINE_TOKENS):
        return True
    for c in pod_spec.get("containers", []) or []:
        if not isinstance(c, dict):
            continue
        img = str(c.get("image", "")).lower()
        cname = str(c.get("name", "")).lower()
        if any(tok in img or tok in cname for tok in INFERENCE_ENGINE_TOKENS):
            return True
    return False


def _requests_gpu(pod_spec: dict[str, Any]) -> tuple[bool, bool]:
    """Return (uses_gpu, uses_mig_profile)."""
    uses_gpu = False
    uses_mig = False
    for c in (pod_spec.get("containers", []) or []) + (pod_spec.get("initContainers", []) or []):
        if not isinstance(c, dict):
            continue
        res = c.get("resources") if isinstance(c.get("resources"), dict) else {}
        for section in ("limits", "requests"):
            sec = res.get(section) if isinstance(res.get(section), dict) else {}
            for k, v in sec.items():
                key = str(k)
                if key == "nvidia.com/gpu" and str(v) not in {"0", ""}:
                    uses_gpu = True
                if key.startswith("nvidia.com/mig-") and str(v) not in {"0", ""}:
                    uses_gpu = True
                    uses_mig = True
    return uses_gpu, uses_mig


def _audit_single_document(doc: dict[str, Any], file_path: str, findings: list[Finding]) -> None:
    if not isinstance(doc, dict):
        return

    # Support bundle format containing top-level lists of workloads/manifests
    if "manifests" in doc and isinstance(doc["manifests"], list):
        for sub in doc["manifests"]:
            if isinstance(sub, dict):
                _audit_single_document(sub, file_path, findings)
    if "workloads" in doc and isinstance(doc["workloads"], list):
        for sub in doc["workloads"]:
            if isinstance(sub, dict):
                _audit_single_document(sub, file_path, findings)

    kind = str(doc.get("kind", "")).strip()
    resource, meta, pod_spec = _extract_pod_spec(doc)
    labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
    annotations = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}

    all_containers: list[dict[str, Any]] = []
    for list_key in ("containers", "initContainers", "ephemeralContainers"):
        c_list = pod_spec.get(list_key)
        if isinstance(c_list, list):
            all_containers.extend(c for c in c_list if isinstance(c, dict))

    pod_sec = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
    uses_gpu, uses_mig = _requests_gpu(pod_spec)
    is_inference = _is_inference_workload(resource, meta, pod_spec, doc)

    # GPU-001: Privileged GPU container
    for c in all_containers:
        c_sec = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        if c_sec.get("privileged") is True:
            cname = str(c.get("name", "container"))
            findings.append(
                _make_finding(
                    "GPU-001",
                    f"{resource}/{cname}",
                    file_path,
                    1,
                    f"Container '{cname}' sets securityContext.privileged=true, exposing host PCIe/NVLink devices.",
                    f"container={cname}, privileged=true",
                )
            )

    # GPU-002: Shared hostIPC / hostPID
    host_ipc = pod_spec.get("hostIPC") is True or doc.get("host_ipc") is True
    host_pid = pod_spec.get("hostPID") is True or doc.get("host_pid") is True
    if host_ipc or host_pid:
        flags = []
        if host_ipc:
            flags.append("hostIPC=true")
        if host_pid:
            flags.append("hostPID=true")
        findings.append(
            _make_finding(
                "GPU-002",
                resource,
                file_path,
                1,
                f"GPU workload enables {', '.join(flags)}, permitting cross-tenant CUDA IPC memory snooping.",
                ", ".join(flags),
            )
        )

    # GPU-003: Unisolated GPU time-slicing / CUDA MPS without MIG in multi-tenant namespaces
    multi_tenant = bool(
        doc.get("multi_tenant")
        or labels.get("tenancy") == "multi-tenant"
        or labels.get("multi-tenant") in {True, "true"}
        or doc.get("shared_gpu_pool")
    )
    mig_cfg = doc.get("mig") if isinstance(doc.get("mig"), dict) else {}
    mig_strategy = str(
        mig_cfg.get("strategy")
        or doc.get("mig_strategy")
        or annotations.get("nvidia.com/mig.strategy", "")
    ).lower()
    sharing = doc.get("sharing") if isinstance(doc.get("sharing"), dict) else {}
    time_slicing = sharing.get("timeSlicing") if isinstance(sharing.get("timeSlicing"), dict) else {}
    mps_cfg = sharing.get("mps") if isinstance(sharing.get("mps"), dict) else {}
    gpu_sharing_mode = str(doc.get("gpu_sharing_mode", "")).lower()

    has_unsafe_sharing = (
        gpu_sharing_mode in {"time-slicing", "timeslicing", "mps", "cuda-mps"}
        or (isinstance(time_slicing.get("replicas"), int) and time_slicing["replicas"] > 1)
        or mps_cfg.get("enabled") is True
    )
    mig_valid = mig_strategy in {"single", "mixed"} or uses_mig
    if (multi_tenant and (uses_gpu or has_unsafe_sharing) and not mig_valid) or (
        has_unsafe_sharing and not mig_valid
    ):
        findings.append(
            _make_finding(
                "GPU-003",
                resource,
                file_path,
                1,
                "Multi-tenant GPU sharing uses time-slicing or CUDA MPS without NVIDIA MIG hardware partitioning.",
                f"multi_tenant={multi_tenant}, sharing_mode={gpu_sharing_mode or 'shared'}, mig.strategy={mig_strategy or 'none'}",
            )
        )

    # GPU-004: Dangerous /dev/nvidia* or /usr/local/cuda hostPath volume mounts
    for vol in pod_spec.get("volumes", []) or []:
        if not isinstance(vol, dict):
            continue
        hp = vol.get("hostPath")
        if isinstance(hp, dict):
            hp_path = str(hp.get("path", "")).strip()
            if any(hp_path == p or hp_path.startswith(p) for p in DANGEROUS_GPU_HOST_PATHS):
                findings.append(
                    _make_finding(
                        "GPU-004",
                        f"{resource}/volume:{vol.get('name', 'unnamed')}",
                        file_path,
                        1,
                        f"Volume mounts raw GPU hostPath '{hp_path}', bypassing NVIDIA Device Plugin / DRA isolation.",
                        f"hostPath={hp_path}",
                    )
                )

    # GPU-005: Cleartext NCCL / RDMA / RoCEv2 collective transport
    nccl_cfg = doc.get("nccl") if isinstance(doc.get("nccl"), dict) else {}
    has_nccl_env = False
    for c in all_containers:
        for env_item in c.get("env", []) or []:
            if isinstance(env_item, dict) and str(env_item.get("name", "")).startswith("NCCL_"):
                has_nccl_env = True
    uses_collective = bool(nccl_cfg) or has_nccl_env or bool(doc.get("rdma_enabled")) or bool(doc.get("rocev2_enabled"))
    if uses_collective:
        encrypted_fabric = bool(
            nccl_cfg.get("tls_enabled")
            or nccl_cfg.get("ipsec_enabled")
            or nccl_cfg.get("wireguard_enabled")
            or doc.get("nccl_encrypted")
        )
        isolated_netpol = bool(
            nccl_cfg.get("isolated_network_policy")
            or doc.get("gpu_fabric_network_policy")
        )
        if not encrypted_fabric or not isolated_netpol:
            findings.append(
                _make_finding(
                    "GPU-005",
                    resource,
                    file_path,
                    1,
                    "Distributed NCCL/RDMA collective fabric lacks transport encryption (TLS/IPsec) or isolated GPU NetworkPolicy.",
                    f"encrypted_fabric={encrypted_fabric}, isolated_network_policy={isolated_netpol}",
                )
            )

    # GPU-006: Missing NVIDIA Confidential Computing (CC-On / H100/B200 TEE attestation)
    regulated = bool(
        doc.get("regulated_weights")
        or doc.get("sovereign_model")
        or str(doc.get("model_classification", "")).lower() in {"sovereign", "regulated", "restricted", "confidential"}
        or str(labels.get("model-classification", "")).lower() in {"sovereign", "regulated", "restricted", "confidential"}
    )
    if regulated:
        cc_cfg = doc.get("confidential_computing") if isinstance(doc.get("confidential_computing"), dict) else {}
        cc_mode = str(cc_cfg.get("mode") or doc.get("nvidia_cc_mode") or annotations.get("nvidia.com/cc", "")).lower()
        tee_verified = bool(cc_cfg.get("tee_attestation_verified") or doc.get("tee_attestation_verified"))
        if cc_mode not in {"on", "cc-on", "enabled", "true"} or not tee_verified:
            findings.append(
                _make_finding(
                    "GPU-006",
                    resource,
                    file_path,
                    1,
                    "Regulated/sovereign model weights run without NVIDIA Confidential Computing (CC-On) and verified TEE attestation.",
                    f"cc_mode={cc_mode or 'off'}, tee_attestation_verified={tee_verified}",
                )
            )

    # GPU-007: Writable model-weight or LoRA adapter PVC mount inside inference serving pods
    if is_inference:
        for c in all_containers:
            cname = str(c.get("name", "container"))
            for vm in c.get("volumeMounts", []) or []:
                if not isinstance(vm, dict):
                    continue
                vname = str(vm.get("name", "")).lower()
                mpath = str(vm.get("mountPath", "")).lower()
                if any(tok in vname or tok in mpath for tok in SENSITIVE_MODEL_MOUNT_TOKENS):
                    if vm.get("readOnly") is not True:
                        findings.append(
                            _make_finding(
                                "GPU-007",
                                f"{resource}/{cname}:{vm.get('name', 'mount')}",
                                file_path,
                                1,
                                f"Inference container '{cname}' mounts model/LoRA volume '{vm.get('name')}' as writable (readOnly != true).",
                                f"mountPath={vm.get('mountPath')}, readOnly={vm.get('readOnly', False)}",
                            )
                        )

    # GPU-008: Unauthenticated Triton / vLLM / Ray Serve inference or dashboard ports
    auth_cfg = doc.get("inference_auth") if isinstance(doc.get("inference_auth"), dict) else {}
    mtls_ok = bool(auth_cfg.get("mtls_enabled") or doc.get("mtls_enabled") or annotations.get("security.istio.io/tlsMode") == "STRICT")
    authn_ok = bool(auth_cfg.get("auth_required") or auth_cfg.get("oidc_enabled") or auth_cfg.get("api_key_required") or doc.get("auth_required"))

    exposed_ports: list[int] = []
    for c in all_containers:
        for p in c.get("ports", []) or []:
            if isinstance(p, dict) and isinstance(p.get("containerPort"), int):
                if p["containerPort"] in INFERENCE_PORTS:
                    exposed_ports.append(p["containerPort"])
    spec_ports = doc.get("spec", {}).get("ports", []) if isinstance(doc.get("spec"), dict) else []
    for p in spec_ports or []:
        if isinstance(p, dict):
            for pk in ("port", "targetPort"):
                if isinstance(p.get(pk), int) and p[pk] in INFERENCE_PORTS:
                    exposed_ports.append(p[pk])
    for ep in doc.get("inference_endpoints", []) or []:
        if isinstance(ep, dict):
            port_val = ep.get("port")
            ep_mtls = bool(ep.get("mtls_enabled"))
            ep_auth = bool(ep.get("auth_required") or ep.get("oidc_enabled"))
            if isinstance(port_val, int) and port_val in INFERENCE_PORTS and not (ep_mtls and ep_auth):
                findings.append(
                    _make_finding(
                        "GPU-008",
                        f"{resource}/endpoint:{ep.get('name', port_val)}",
                        file_path,
                        1,
                        f"Inference/dashboard endpoint on port {port_val} lacks enforced mTLS and authentication.",
                        f"port={port_val}, mtls={ep_mtls}, auth={ep_auth}",
                    )
                )
    if exposed_ports and not (mtls_ok and authn_ok):
        ports_str = ",".join(str(p) for p in sorted(set(exposed_ports)))
        findings.append(
            _make_finding(
                "GPU-008",
                resource,
                file_path,
                1,
                f"Inference/dashboard port(s) [{ports_str}] exposed without enforced mTLS and AuthZ.",
                f"ports={ports_str}, mtls={mtls_ok}, auth={authn_ok}",
            )
        )

    # GPU-009: Missing GPU ResourceQuota / LimitRange or uncapped GPU HPA maxReplicas
    if kind == "ResourceQuota" or "resource_quota" in doc:
        rq = doc.get("resource_quota") if isinstance(doc.get("resource_quota"), dict) else doc.get("spec", {})
        hard = rq.get("hard") if isinstance(rq, dict) and isinstance(rq.get("hard"), dict) else rq
        gpu_cap = None
        if isinstance(hard, dict):
            for k in ("requests.nvidia.com/gpu", "limits.nvidia.com/gpu", "nvidia.com/gpu", "max_gpus"):
                if k in hard:
                    gpu_cap = hard[k]
                    break
        if gpu_cap is None or (isinstance(gpu_cap, (int, float)) and gpu_cap <= 0):
            findings.append(
                _make_finding(
                    "GPU-009",
                    resource,
                    file_path,
                    1,
                    "GPU namespace ResourceQuota does not cap nvidia.com/gpu allocation.",
                    f"gpu_cap={gpu_cap}",
                )
            )

    if kind == "HorizontalPodAutoscaler" or "hpa" in doc:
        hpa_spec = doc.get("hpa") if isinstance(doc.get("hpa"), dict) else doc.get("spec", {})
        max_rep = hpa_spec.get("maxReplicas") if isinstance(hpa_spec, dict) else None
        ceiling = int(hpa_spec.get("max_allowed_replicas", 32)) if isinstance(hpa_spec, dict) else 32
        if max_rep is None or (isinstance(max_rep, int) and max_rep > ceiling):
            findings.append(
                _make_finding(
                    "GPU-009",
                    resource,
                    file_path,
                    1,
                    f"GPU HorizontalPodAutoscaler maxReplicas ({max_rep}) is uncapped or exceeds safe ceiling ({ceiling}).",
                    f"maxReplicas={max_rep}, ceiling={ceiling}",
                )
            )
    elif doc.get("gpu_namespace_policy") is not None and isinstance(doc.get("gpu_namespace_policy"), dict):
        ns_pol = doc["gpu_namespace_policy"]
        if not ns_pol.get("has_resource_quota") or not ns_pol.get("has_limit_range"):
            findings.append(
                _make_finding(
                    "GPU-009",
                    resource,
                    file_path,
                    1,
                    "GPU namespace lacks ResourceQuota or LimitRange economic guardrails.",
                    f"has_resource_quota={ns_pol.get('has_resource_quota')}, has_limit_range={ns_pol.get('has_limit_range')}",
                )
            )

    # GPU-010: Over-privileged Kubernetes ServiceAccount on GPU worker pods
    automount = pod_spec.get("automountServiceAccountToken")
    sa_perms = doc.get("service_account_permissions") if isinstance(doc.get("service_account_permissions"), list) else []
    sa_roles = doc.get("service_account_roles") if isinstance(doc.get("service_account_roles"), list) else []
    risky_perms = [
        p
        for p in sa_perms
        if str(p).lower() in {"pods/exec", "secrets", "secrets:read", "secrets:get", "secrets:list", "*", "*/*"}
    ]
    risky_roles = [r for r in sa_roles if str(r).lower() in {"cluster-admin", "admin", "edit"}]
    if (automount is True or (automount is None and (risky_perms or risky_roles))) and (risky_perms or risky_roles):
        findings.append(
            _make_finding(
                "GPU-010",
                resource,
                file_path,
                1,
                "GPU worker pod automounts an over-privileged ServiceAccount granting pods/exec, secrets, or admin RBAC.",
                f"automount={automount if automount is not None else True}, perms={risky_perms}, roles={risky_roles}",
            )
        )

    # GPU-011: Unpinned mutable container image tag (:latest or missing @sha256: digest)
    for c in all_containers:
        img = str(c.get("image", "")).strip()
        if not img:
            continue
        if img.endswith(":latest") or not SHA256_DIGEST_RE.search(img):
            cname = str(c.get("name", "container"))
            findings.append(
                _make_finding(
                    "GPU-011",
                    f"{resource}/{cname}",
                    file_path,
                    1,
                    f"GPU container image '{img}' is mutable or lacks an immutable @sha256 digest pin.",
                    f"image={img}",
                )
            )

    # GPU-012: Missing seccomp (RuntimeDefault/Localhost) or excessive Linux capabilities
    pod_seccomp = (
        pod_sec.get("seccompProfile", {}).get("type")
        if isinstance(pod_sec.get("seccompProfile"), dict)
        else None
    )
    for c in all_containers:
        cname = str(c.get("name", "container"))
        c_sec = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
        c_seccomp = (
            c_sec.get("seccompProfile", {}).get("type")
            if isinstance(c_sec.get("seccompProfile"), dict)
            else pod_seccomp
        )
        caps = c_sec.get("capabilities") if isinstance(c_sec.get("capabilities"), dict) else {}
        added_caps = [str(cap).upper() for cap in (caps.get("add") or [])]
        bad_caps = sorted(set(added_caps) & DANGEROUS_CAPS)
        if c_seccomp not in {"RuntimeDefault", "Localhost"} or bad_caps:
            findings.append(
                _make_finding(
                    "GPU-012",
                    f"{resource}/{cname}",
                    file_path,
                    1,
                    f"Container '{cname}' lacks RuntimeDefault/Localhost seccomp or adds excessive capabilities {bad_caps}.",
                    f"seccomp={c_seccomp or 'none'}, dangerous_caps={bad_caps}",
                )
            )

    # GPU-013: Missing DRA ResourceClaim tenant isolation labels or shared DeviceClass across untrusted namespaces
    if kind in {"ResourceClaim", "ResourceClaimTemplate", "DeviceClass"} or "dra" in doc:
        dra = doc.get("dra") if isinstance(doc.get("dra"), dict) else doc
        dra_labels = dra.get("labels") if isinstance(dra.get("labels"), dict) else labels
        tenant_label = (
            dra_labels.get("tenant.security/isolation")
            or dra_labels.get("tenant-id")
            or dra.get("tenant_isolation_label")
        )
        shared_untrusted = bool(
            dra.get("shared_across_untrusted_namespaces")
            or dra.get("allowCrossNamespaceSharing")
        )
        if not tenant_label or shared_untrusted:
            findings.append(
                _make_finding(
                    "GPU-013",
                    resource,
                    file_path,
                    1,
                    "DRA ResourceClaim/DeviceClass omits tenant isolation labels or allows sharing across untrusted namespaces.",
                    f"tenant_label={tenant_label or 'missing'}, shared_untrusted={shared_untrusted}",
                )
            )

    # GPU-014: DCGM Exporter /metrics on port 9400 exposed cluster-wide without TLS or scrape allowlist
    dcgm_cfg = doc.get("dcgm_exporter") if isinstance(doc.get("dcgm_exporter"), dict) else None
    is_dcgm_pod = "dcgm" in resource.lower() or any(
        "dcgm" in str(c.get("image", "")).lower() or "dcgm" in str(c.get("name", "")).lower()
        for c in all_containers
    )
    if dcgm_cfg is not None:
        tls_ok = bool(dcgm_cfg.get("tls_enabled"))
        allowlist = dcgm_cfg.get("scrape_allowlist") or []
        cluster_wide = bool(dcgm_cfg.get("cluster_wide_exposed"))
        if not tls_ok or not allowlist or cluster_wide:
            findings.append(
                _make_finding(
                    "GPU-014",
                    resource,
                    file_path,
                    1,
                    "DCGM Exporter /metrics (port 9400) lacks TLS encryption or Prometheus scrape allowlist.",
                    f"tls={tls_ok}, allowlist_count={len(allowlist)}, cluster_wide={cluster_wide}",
                )
            )
    elif is_dcgm_pod:
        has_9400 = any(
            isinstance(p, dict) and p.get("containerPort") == 9400
            for c in all_containers
            for p in (c.get("ports") or [])
        )
        tls_ok = bool(doc.get("tls_enabled") or annotations.get("dcgm.nvidia.com/tls") == "true")
        allowlist = doc.get("scrape_allowlist") or []
        if has_9400 and (not tls_ok or not allowlist):
            findings.append(
                _make_finding(
                    "GPU-014",
                    resource,
                    file_path,
                    1,
                    "DCGM Exporter pod exposes port 9400 without TLS and scrape allowlist enforcement.",
                    f"port=9400, tls={tls_ok}, allowlist_count={len(allowlist)}",
                )
            )

    # GPU-015: Unencrypted NVMe local scratch / checkpoint ephemeral storage for PII fine-tuning
    ckpt_cfg = doc.get("checkpoint_storage") if isinstance(doc.get("checkpoint_storage"), dict) else None
    if ckpt_cfg is not None:
        contains_pii = bool(ckpt_cfg.get("contains_pii") or doc.get("contains_pii"))
        encrypted = bool(
            ckpt_cfg.get("encrypted")
            or ckpt_cfg.get("luks_encrypted")
            or ckpt_cfg.get("kms_encrypted")
        )
        if contains_pii and not encrypted:
            findings.append(
                _make_finding(
                    "GPU-015",
                    resource,
                    file_path,
                    1,
                    "Local NVMe scratch/checkpoint storage for PII fine-tuning is unencrypted.",
                    f"storage_type={ckpt_cfg.get('type', 'nvme-local')}, contains_pii=true, encrypted=false",
                )
            )

    # GPU-016: Unconstrained egress from GPU training pods
    role = str(doc.get("role") or labels.get("workload-role", "")).lower()
    egress_cfg = doc.get("egress_policy")
    if isinstance(egress_cfg, dict):
        default_deny = bool(egress_cfg.get("default_deny"))
        allowed_cidrs = [str(c) for c in (egress_cfg.get("allowed_cidrs") or [])]
        if not default_deny or "0.0.0.0/0" in allowed_cidrs or "::/0" in allowed_cidrs:
            findings.append(
                _make_finding(
                    "GPU-016",
                    resource,
                    file_path,
                    1,
                    "GPU training workload egress policy permits unconstrained outbound traffic (0.0.0.0/0 or no default-deny).",
                    f"default_deny={default_deny}, allowed_cidrs={allowed_cidrs}",
                )
            )
    elif isinstance(egress_cfg, str) and egress_cfg.lower() in {"allow-all", "unrestricted", "none"}:
        findings.append(
            _make_finding(
                "GPU-016",
                resource,
                file_path,
                1,
                f"GPU training workload egress policy is '{egress_cfg}', enabling outbound weight exfiltration.",
                f"egress_policy={egress_cfg}",
            )
        )
    elif kind == "NetworkPolicy" and isinstance(doc.get("spec"), dict):
        np_spec = doc["spec"]
        for rule in np_spec.get("egress", []) or []:
            if not isinstance(rule, dict):
                continue
            for to_entry in rule.get("to", []) or []:
                if isinstance(to_entry, dict) and isinstance(to_entry.get("ipBlock"), dict):
                    cidr = str(to_entry["ipBlock"].get("cidr", ""))
                    if cidr in {"0.0.0.0/0", "::/0"}:
                        findings.append(
                            _make_finding(
                                "GPU-016",
                                resource,
                                file_path,
                                1,
                                f"GPU NetworkPolicy allows unrestricted egress to {cidr}.",
                                f"cidr={cidr}",
                            )
                        )
    elif role == "training" and doc.get("egress_restricted") is False:
        findings.append(
            _make_finding(
                "GPU-016",
                resource,
                file_path,
                1,
                "GPU training workload explicitly disables egress restriction (egress_restricted=false).",
                "role=training, egress_restricted=false",
            )
        )

    # GPU-017: Unsafe pickle/PyTorch .pt/.bin weight loading without safetensors & SHA-256 verification
    loader_cfg = doc.get("weight_loader") if isinstance(doc.get("weight_loader"), dict) else None
    if loader_cfg is not None:
        allow_pickle = bool(loader_cfg.get("allow_pickle"))
        wfmt = str(loader_cfg.get("format", "")).lower().lstrip(".")
        enforce_st = loader_cfg.get("enforce_safetensors")
        sha_verified = loader_cfg.get("sha256_manifest_verified")
        if allow_pickle or wfmt in UNSAFE_WEIGHT_FORMATS or enforce_st is False or sha_verified is False:
            findings.append(
                _make_finding(
                    "GPU-017",
                    resource,
                    file_path,
                    1,
                    "Model weight loader permits unsafe pickle/.pt/.bin deserialization or skips safetensors/SHA-256 verification.",
                    f"format={wfmt or 'unspecified'}, allow_pickle={allow_pickle}, enforce_safetensors={enforce_st}, sha256_verified={sha_verified}",
                )
            )
    for c in all_containers:
        args_text = " ".join(str(x) for x in (c.get("command") or []) + (c.get("args") or []))
        if re.search(r"(--load-format\s+pt\b|allow_pickle\s*=\s*true|\.pt\b|\.ckpt\b)", args_text, re.IGNORECASE):
            if "safetensors" not in args_text.lower():
                findings.append(
                    _make_finding(
                        "GPU-017",
                        f"{resource}/{c.get('name', 'container')}",
                        file_path,
                        1,
                        "Container startup arguments permit legacy pickle/.pt weight loading without safetensors enforcement.",
                        f"args={args_text[:120]}",
                    )
                )

    # GPU-018: Missing GPU node taint/toleration separation
    node_pools = doc.get("gpu_node_pools") if isinstance(doc.get("gpu_node_pools"), list) else []
    for pool in node_pools:
        if not isinstance(pool, dict):
            continue
        pname = str(pool.get("name", "gpu-pool"))
        taints = pool.get("taints") if isinstance(pool.get("taints"), list) else []
        has_gpu_taint = any(
            isinstance(t, dict)
            and str(t.get("key", "")) == "nvidia.com/gpu"
            and str(t.get("effect", "")) in {"NoSchedule", "NoExecute"}
            for t in taints
        )
        if not has_gpu_taint:
            findings.append(
                _make_finding(
                    "GPU-018",
                    f"NodePool/{pname}",
                    file_path,
                    1,
                    f"Dedicated GPU node pool '{pname}' lacks nvidia.com/gpu:NoSchedule taint separation.",
                    f"pool={pname}, taints_count={len(taints)}",
                )
            )
    if kind == "Node" and labels.get("nvidia.com/gpu.present") in {True, "true"}:
        taints = doc.get("spec", {}).get("taints", []) if isinstance(doc.get("spec"), dict) else []
        has_gpu_taint = any(
            isinstance(t, dict)
            and str(t.get("key", "")) == "nvidia.com/gpu"
            and str(t.get("effect", "")) in {"NoSchedule", "NoExecute"}
            for t in taints
        )
        if not has_gpu_taint:
            findings.append(
                _make_finding(
                    "GPU-018",
                    resource,
                    file_path,
                    1,
                    "Dedicated GPU Node lacks nvidia.com/gpu:NoSchedule taint.",
                    f"node={resource}, taints_count={len(taints)}",
                )
            )
    # Check general-purpose untrusted pod tolerating GPU nodes
    if not uses_gpu and role in {"general", "general-purpose", "untrusted", "web"}:
        for tol in pod_spec.get("tolerations", []) or []:
            if not isinstance(tol, dict):
                continue
            tkey = str(tol.get("key", ""))
            top = str(tol.get("operator", ""))
            if tkey == "nvidia.com/gpu" or (not tkey and top == "Exists"):
                findings.append(
                    _make_finding(
                        "GPU-018",
                        resource,
                        file_path,
                        1,
                        "Non-GPU general-purpose pod carries GPU or wildcard toleration allowing placement onto dedicated GPU nodes.",
                        f"toleration_key={tkey or '*'}, operator={top or 'Equal'}",
                    )
                )


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    dedup: dict[str, Finding] = {}
    for f in findings:
        dedup[f.fingerprint] = f
    return sorted(
        dedup.values(),
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.file_path, f.line, f.resource, f.fingerprint),
    )


def audit_config(config: dict[str, Any] | list[dict[str, Any]], source_path: str = "<memory>") -> list[Finding]:
    """Audit structured Kubernetes GPU manifest dict(s) across GPU-001..GPU-018."""
    findings: list[Finding] = []
    docs = config if isinstance(config, list) else [config]
    for doc in docs:
        _audit_single_document(doc, source_path, findings)
    return _sort_findings(findings)


def audit_text(content: str, file_path: str = "<memory>") -> list[Finding]:
    """Parse JSON or YAML-subset GPU Kubernetes manifest text and audit all 18 rules."""
    stripped = content.strip()
    if not stripped:
        return []
    docs: list[dict[str, Any]] = []
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                docs = [loaded]
            elif isinstance(loaded, list):
                docs = [d for d in loaded if isinstance(d, dict)]
        except json.JSONDecodeError:
            docs = parse_yaml_subset(content)
    else:
        docs = parse_yaml_subset(content)
    return audit_config(docs, source_path=file_path)


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit GPU Kubernetes JSON/YAML files at target path."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in {".json", ".yaml", ".yml"}
    )
    all_findings: list[Finding] = []
    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(audit_text(content, file_path=str(path)))
    return _sort_findings(all_findings)


def calculate_gpu_dow_exposure(
    gpu_sku: str = "H100-80GB",
    gpu_count_per_replica: int = 8,
    min_replicas: int = 1,
    max_replicas: int = 64,
    mig_slices_per_gpu: int = 1,
    attack_duration_hours: float = 24.0,
    has_resource_quota: bool = False,
    has_hpa_cap: bool = False,
    has_edge_rate_limit: bool = False,
    quota_gpu_limit: int | None = None,
    hourly_rate_usd: float | None = None,
) -> dict[str, Any]:
    """Calculate GPU Denial-of-Wallet (DoW) financial blast radius (LS-143 ($129) / tool_317-318)."""
    if gpu_count_per_replica <= 0 or min_replicas <= 0 or max_replicas < min_replicas:
        raise ValueError("Replica counts and gpu_count_per_replica must be positive with max_replicas >= min_replicas.")
    if mig_slices_per_gpu <= 0 or attack_duration_hours <= 0:
        raise ValueError("mig_slices_per_gpu and attack_duration_hours must be positive.")

    sku_meta = GPU_SKU_CATALOG.get(gpu_sku, GPU_SKU_CATALOG["H100-80GB"])
    rate = float(hourly_rate_usd) if hourly_rate_usd is not None else sku_meta["hourly_rate_usd"]
    vram_gb = sku_meta["vram_gb"]
    effective_slices = min(float(mig_slices_per_gpu), sku_meta["max_mig_slices"])
    vram_per_slice = round(vram_gb / effective_slices, 2)

    unmitigated_peak_gpus = max_replicas * gpu_count_per_replica
    effective_peak_gpus = unmitigated_peak_gpus
    if has_resource_quota and quota_gpu_limit is not None and quota_gpu_limit > 0:
        effective_peak_gpus = min(effective_peak_gpus, quota_gpu_limit)
    if has_hpa_cap:
        effective_peak_gpus = min(effective_peak_gpus, max(min_replicas, min(max_replicas, 16)) * gpu_count_per_replica)

    # Edge rate-limiting dampens sustained burst saturation factor
    saturation_factor = 0.35 if has_edge_rate_limit else 1.0
    unmitigated_hourly = round(unmitigated_peak_gpus * rate, 2)
    effective_hourly = round(effective_peak_gpus * rate * saturation_factor, 2)
    unmitigated_blast = round(unmitigated_hourly * attack_duration_hours, 2)
    effective_blast = round(effective_hourly * attack_duration_hours, 2)
    savings = round(max(0.0, unmitigated_blast - effective_blast), 2)
    monthly_runaway = round(effective_hourly * 24.0 * 30.0, 2)

    risk_score = 20
    if not has_resource_quota:
        risk_score += 30
    if not has_hpa_cap:
        risk_score += 20
    if not has_edge_rate_limit:
        risk_score += 15
    if effective_blast >= 25_000:
        risk_score += 15
    elif effective_blast >= 5_000:
        risk_score += 10
    risk_score = min(100, risk_score)

    if risk_score >= 80:
        risk_tier = "CRITICAL"
    elif risk_score >= 60:
        risk_tier = "HIGH"
    elif risk_score >= 35:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "LOW"

    recs: list[str] = []
    if not has_resource_quota:
        recs.append("Apply namespace ResourceQuota capping requests.nvidia.com/gpu and limits.nvidia.com/gpu (GPU-009).")
    if not has_hpa_cap:
        recs.append("Enforce bounded HPA maxReplicas and scale-up stabilizationWindowSeconds (GPU-009).")
    if not has_edge_rate_limit:
        recs.append("Enable Cloudflare Edge token-bucket rate limiting and Turnstile ahead of GPU inference (CFE-008/CFE-015).")
    if mig_slices_per_gpu == 1 and sku_meta["max_mig_slices"] > 1:
        recs.append("Consider NVIDIA MIG partitioning for small/medium multi-tenant inference models (GPU-003).")

    return {
        "ecosystem_ref": "LS-143 ($129) / tool_317-318",
        "gpu_sku": gpu_sku,
        "hourly_rate_usd": rate,
        "vram_gb_per_gpu": vram_gb,
        "mig_slices_per_gpu": int(effective_slices),
        "effective_vram_gb_per_slice": vram_per_slice,
        "unmitigated_peak_gpus": unmitigated_peak_gpus,
        "effective_peak_gpus": effective_peak_gpus,
        "unmitigated_hourly_burn_usd": unmitigated_hourly,
        "effective_hourly_burn_usd": effective_hourly,
        "attack_duration_hours": attack_duration_hours,
        "unmitigated_blast_radius_usd": unmitigated_blast,
        "effective_blast_radius_usd": effective_blast,
        "savings_from_controls_usd": savings,
        "monthly_runaway_exposure_usd": monthly_runaway,
        "dow_risk_score": risk_score,
        "risk_tier": risk_tier,
        "recommendations": recs,
    }


def build_sarif(findings: list[Finding], target: str) -> dict[str, Any]:
    rules = [
        {
            "id": meta["rule_id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["short_description"]},
            "fullDescription": {"text": f"{meta['short_description']} Remediation: {meta['remediation']}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
            "properties": {
                "severity": meta["severity"],
                "cvss": meta["cvss"],
                "cwe": meta["cwe"],
                "frameworks": meta["frameworks"],
            },
        }
        for _, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {
                "pillar": f.pillar,
                "severity": f.severity,
                "cvss": f.cvss,
                "cwe": f.cwe,
                "resource": f.resource,
                "evidence": f.evidence,
                "frameworks": f.frameworks,
            },
        }
        for f in findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"target": target, "pillar": PILLAR_ID, "ecosystem": "LS-143 ($129) / tool_317-318"},
            }
        ],
    }


def format_markdown(findings: list[Finding], target: str) -> str:
    lines = [
        f"# AI GPU Kubernetes Isolation Audit (`{target}`)",
        "",
        f"- **Total Findings**: {len(findings)}",
        f"- **Ecosystem**: `LS-143 ($129)` / `tool_317`–`tool_318`",
        "",
        "| Rule | Severity | CVSS | CWE | Resource | Message |",
        "|------|----------|------|-----|----------|---------|",
    ]
    for f in findings:
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | {f.cvss:.1f} | {f.cwe} | `{f.resource}` | {f.message} |")
    if not findings:
        lines.append("| — | PASS | — | — | — | Zero GPU isolation findings detected. |")
    return "\n".join(lines) + "\n"


def evaluate_fail_on(findings: list[Finding], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on.upper()]
    return 1 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: AI GPU & Multi-Tenant Kubernetes Isolation Auditor (GPU-001..GPU-018 | LS-143 ($129) / tool_317-318)"
    )
    parser.add_argument("--input", required=True, help="Manifest file or directory to audit")
    parser.add_argument("--format", choices=["json", "sarif", "markdown"], default="json", help="Output format")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity",
    )
    parser.add_argument("--out", default=None, help="Optional file path to write formatted report")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.input)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.format == "sarif":
        rendered = json.dumps(build_sarif(findings, args.input), indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(findings, args.input)
    else:
        payload = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "pillar": PILLAR_ID,
            "target": args.input,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        rendered = json.dumps(payload, indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return evaluate_fail_on(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
