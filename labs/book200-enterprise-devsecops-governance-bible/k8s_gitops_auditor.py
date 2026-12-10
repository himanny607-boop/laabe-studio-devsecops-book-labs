"""Domain 2: Kubernetes, SLSA Supply Chain & ArgoCD GitOps Auditor.

Evaluates rules ENT-K8S-001 through ENT-K8S-010 covering privileged containers,
HostPath mounts, Pod Security Standards (restricted), default-deny NetworkPolicy,
cluster-admin bindings, ArgoCD default AppProject abuse, wildcard sourceRepos,
unsigned container images / missing Cosign digest pins, privileged CI DinD
runners, SLSA Level 3 provenance gates, and unrestricted egress/Secret exposure.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Sequence, Tuple

from core_engine import (
    DomainAuditResult,
    Finding,
    RuleSpec,
    extract_section,
    make_finding,
    run_domain_cli,
    summarize_domain,
)

DOMAIN_NAME = "k8s_gitops"
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")

K8S_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-K8S-001",
        domain=DOMAIN_NAME,
        title="Privileged Container or HostPath Volume Mount Detected",
        severity="CRITICAL",
        description=(
            "Containers running with securityContext.privileged=true or mounting "
            "hostPath volumes allow immediate container escape to the underlying node."
        ),
        remediation=(
            "Set allowPrivilegeEscalation=false, privileged=false, readOnlyRootFilesystem=true, "
            "drop ALL Linux capabilities, and eliminate hostPath mounts."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.8.9", "A.8.20"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("2.2.1", "2.2.4"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-250",
        tool_ref="tool_246",
    ),
    RuleSpec(
        rule_id="ENT-K8S-002",
        domain=DOMAIN_NAME,
        title="Namespace Missing Pod Security Standards Restricted Enforcement",
        severity="HIGH",
        description=(
            "Production Kubernetes namespaces must enforce the Kubernetes Pod Security "
            "Admission label pod-security.kubernetes.io/enforce=restricted."
        ),
        remediation=(
            "Label every workload namespace with pod-security.kubernetes.io/enforce: restricted "
            "and pod-security.kubernetes.io/audit: restricted."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC8.1"),
            "ISO_27001_2022": ("A.8.9",),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("2.2.1", "6.3.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-276",
        tool_ref="tool_246",
    ),
    RuleSpec(
        rule_id="ENT-K8S-003",
        domain=DOMAIN_NAME,
        title="Workload Namespace Missing Default-Deny NetworkPolicy",
        severity="HIGH",
        description=(
            "Without a default-deny ingress and egress NetworkPolicy, a compromised pod "
            "can move laterally across every service in the cluster."
        ),
        remediation=(
            "Deploy a zero-trust default-deny-all NetworkPolicy selecting all pods ({}) "
            "in every namespace and allowlist only explicit peer namespaces and ports."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6",),
            "ISO_27001_2022": ("A.8.20", "A.8.22"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("1.2.1", "1.3.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-284",
        tool_ref="tool_246",
    ),
    RuleSpec(
        rule_id="ENT-K8S-004",
        domain=DOMAIN_NAME,
        title="Broad cluster-admin ClusterRoleBinding Detected",
        severity="CRITICAL",
        description=(
            "Binding system:masters or cluster-admin to developer groups, default "
            "ServiceAccounts, or CI bots grants unrestricted cluster takeover."
        ),
        remediation=(
            "Remove cluster-admin bindings from workloads and human groups; use "
            "namespace-scoped RoleBindings with JIT elevation for break-glass ops."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.3"),
            "ISO_27001_2022": ("A.5.15", "A.8.2"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.1", "7.2.2"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-269",
        tool_ref="tool_246",
    ),
    RuleSpec(
        rule_id="ENT-K8S-005",
        domain=DOMAIN_NAME,
        title="ArgoCD Production Application Bound to default AppProject",
        severity="HIGH",
        description=(
            "The built-in ArgoCD 'default' AppProject permits any source repository, "
            "any destination cluster, and any Kubernetes resource kind."
        ),
        remediation=(
            "Create dedicated tenant AppProjects with explicit destinations, RBAC roles, "
            "and clusterResourceWhitelist restrictions; forbid 'default' in production."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC8.1"),
            "ISO_27001_2022": ("A.8.32",),
            "HIPAA": ("164.308(a)(4)",),
            "PCI_DSS_4_0": ("6.4.1", "7.2.2"),
            "EU_AI_Act": ("Art.9", "Art.15"),
        },
        cwe="CWE-284",
        tool_ref="tool_247",
    ),
    RuleSpec(
        rule_id="ENT-K8S-006",
        domain=DOMAIN_NAME,
        title="ArgoCD AppProject Allows Wildcard sourceRepos: ['*']",
        severity="CRITICAL",
        description=(
            "Allowing sourceRepos=['*'] lets any attacker or misconfigured manifest "
            "sync untrusted external Git repositories directly into production clusters."
        ),
        remediation=(
            "Pin ArgoCD AppProject sourceRepos to verified organization HTTPS/SSH Git "
            "repository URLs and enforce GPG commit signature verification."
        ),
        frameworks={
            "SOC2_Type_II": ("CC8.1",),
            "ISO_27001_2022": ("A.8.32",),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.5.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-494",
        tool_ref="tool_247",
    ),
    RuleSpec(
        rule_id="ENT-K8S-007",
        domain=DOMAIN_NAME,
        title="Unsigned Container Image or Missing Immutable Cosign Digest Pin",
        severity="CRITICAL",
        description=(
            "Deploying mutable image tags (e.g., :latest) or unverified images without "
            "Cosign signature verification enables supply-chain image substitution."
        ),
        remediation=(
            "Pin all container images by immutable @sha256:<64-hex> digest and enforce "
            "Kyverno/Sigstore Cosign signature verification at admission time."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.1", "CC8.1"),
            "ISO_27001_2022": ("A.8.25", "A.8.32"),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.3.2", "6.4.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-345",
        tool_ref="LS-117",
    ),
    RuleSpec(
        rule_id="ENT-K8S-008",
        domain=DOMAIN_NAME,
        title="CI Runner Executing Privileged Docker-in-Docker (DinD)",
        severity="CRITICAL",
        description=(
            "Privileged DinD CI runners expose the host Docker daemon and kernel, "
            "allowing malicious PR code to hijack runner OIDC tokens and signing keys."
        ),
        remediation=(
            "Replace privileged DinD with rootless BuildKit, Kaniko, or ephemeral VM "
            "isolated builders with zero host socket mounts."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC8.1"),
            "ISO_27001_2022": ("A.8.25", "A.8.31"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("6.3.1", "6.5.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-250",
        tool_ref="LS-117",
    ),
    RuleSpec(
        rule_id="ENT-K8S-009",
        domain=DOMAIN_NAME,
        title="Missing SLSA Level 3 Provenance Verification Gate",
        severity="HIGH",
        description=(
            "Production artifacts deployed via GitOps must carry verified non-falsifiable "
            "SLSA v1.0 Level 3 build provenance attestations."
        ),
        remediation=(
            "Generate signed SLSA provenance in isolated hermetic CI builders and verify "
            "attestations in admission control prior to cluster rollout."
        ),
        frameworks={
            "SOC2_Type_II": ("CC8.1",),
            "ISO_27001_2022": ("A.8.25", "A.8.32"),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.3.2", "6.5.1"),
            "EU_AI_Act": ("Art.11", "Art.15"),
        },
        cwe="CWE-345",
        tool_ref="LS-117",
    ),
    RuleSpec(
        rule_id="ENT-K8S-010",
        domain=DOMAIN_NAME,
        title="Unrestricted Pod Egress or Plaintext Secret Volume/Env Exposure",
        severity="HIGH",
        description=(
            "Workloads with unrestricted 0.0.0.0/0 egress or raw Kubernetes Secret "
            "environment variables expose credentials to exfiltration and crash dumps."
        ),
        remediation=(
            "Restrict pod egress via FQDN/CIDR allowlists and inject secrets via "
            "External Secrets Operator / CSI Secrets Store with ephemeral memory tmpfs."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.7"),
            "ISO_27001_2022": ("A.8.20", "A.8.24"),
            "HIPAA": ("164.312(a)(2)(iv)",),
            "PCI_DSS_4_0": ("1.3.2", "3.5.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-522",
        tool_ref="tool_246",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in K8S_RULES}


def audit_k8s_gitops(config: Dict[str, Any], artifact_uri: str = "k8s_gitops.json") -> DomainAuditResult:
    """Run all 10 Kubernetes, SLSA, and ArgoCD GitOps rules."""
    data = extract_section(config, ("k8s_gitops", "kubernetes", "k8s", "domain2_k8s"))
    findings: List[Finding] = []

    # ENT-K8S-001, ENT-K8S-007, ENT-K8S-010: Workloads / Pods
    workloads = data.get("workloads", [])
    if isinstance(workloads, list):
        for wl in workloads:
            if not isinstance(wl, dict):
                continue
            wl_name = str(wl.get("name", "unnamed-workload"))
            ns = str(wl.get("namespace", "default"))
            res_id = f"k8s:{ns}/{wl_name}"

            privileged = bool(wl.get("privileged", False))
            host_path = bool(wl.get("host_path_mount", False))
            for container in wl.get("containers", []):
                if isinstance(container, dict):
                    sc = container.get("securityContext", {}) or {}
                    if sc.get("privileged") is True:
                        privileged = True
            for vol in wl.get("volumes", []):
                if isinstance(vol, dict) and ("hostPath" in vol or vol.get("type") == "hostPath"):
                    host_path = True

            if privileged or host_path:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-001"],
                        resource=res_id,
                        message=f"Workload '{res_id}' uses privileged container ({privileged}) or hostPath mount ({host_path}).",
                        artifact_uri=artifact_uri,
                        evidence={"workload": res_id, "privileged": privileged, "host_path_mount": host_path},
                    )
                )

            image = str(wl.get("image", ""))
            cosign_verified = bool(wl.get("cosign_verified", False))
            has_digest = bool(DIGEST_RE.search(image))
            if (image and not has_digest) or (not cosign_verified):
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-007"],
                        resource=res_id,
                        message=f"Workload '{res_id}' image '{image}' is not pinned by @sha256 digest or lacks Cosign verification.",
                        artifact_uri=artifact_uri,
                        evidence={"workload": res_id, "image": image, "has_digest": has_digest, "cosign_verified": cosign_verified},
                    )
                )

            unrestricted_egress = bool(wl.get("unrestricted_egress", False))
            plaintext_secret_env = bool(wl.get("plaintext_secret_env", False))
            if unrestricted_egress or plaintext_secret_env:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-010"],
                        resource=res_id,
                        message=(
                            f"Workload '{res_id}' has unrestricted egress ({unrestricted_egress}) "
                            f"or plaintext secret env exposure ({plaintext_secret_env})."
                        ),
                        artifact_uri=artifact_uri,
                        evidence={"workload": res_id, "unrestricted_egress": unrestricted_egress, "plaintext_secret_env": plaintext_secret_env},
                    )
                )

    # ENT-K8S-002 & ENT-K8S-003: Namespaces PSS Restricted + NetworkPolicy
    namespaces = data.get("namespaces", [])
    if isinstance(namespaces, list):
        for ns_obj in namespaces:
            if not isinstance(ns_obj, dict):
                continue
            ns_name = str(ns_obj.get("name", "default"))
            pss_level = str(ns_obj.get("pod_security_enforce", "")).lower()
            labels = ns_obj.get("labels", {}) or {}
            if not pss_level and isinstance(labels, dict):
                pss_level = str(labels.get("pod-security.kubernetes.io/enforce", "")).lower()
            if pss_level != "restricted":
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-002"],
                        resource=f"k8s:namespace/{ns_name}",
                        message=f"Namespace '{ns_name}' enforces PSS='{pss_level or 'none'}' instead of 'restricted'.",
                        artifact_uri=artifact_uri,
                        evidence={"namespace": ns_name, "pod_security_enforce": pss_level or "none"},
                    )
                )

            has_default_deny = bool(ns_obj.get("default_deny_network_policy", False))
            if not has_default_deny:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-003"],
                        resource=f"k8s:namespace/{ns_name}",
                        message=f"Namespace '{ns_name}' is missing a default-deny ingress/egress NetworkPolicy.",
                        artifact_uri=artifact_uri,
                        evidence={"namespace": ns_name, "default_deny_network_policy": False},
                    )
                )

    # ENT-K8S-004: Broad cluster-admin ClusterRoleBindings
    bindings = data.get("rbac_bindings", [])
    if isinstance(bindings, list):
        for bind in bindings:
            if not isinstance(bind, dict):
                continue
            b_name = str(bind.get("name", "unnamed-binding"))
            role_ref = str(bind.get("role_ref", "")).lower()
            subject = str(bind.get("subject", ""))
            is_jit = bool(bind.get("jit_break_glass_only", False))
            if role_ref in ("cluster-admin", "system:masters") and not is_jit:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-004"],
                        resource=f"k8s:clusterrolebinding/{b_name}",
                        message=f"Persistent cluster-admin binding '{b_name}' assigned to '{subject}'.",
                        artifact_uri=artifact_uri,
                        evidence={"binding": b_name, "role_ref": role_ref, "subject": subject},
                    )
                )

    # ENT-K8S-005 & ENT-K8S-006: ArgoCD Applications & AppProjects
    argocd = data.get("argocd", {})
    if isinstance(argocd, dict):
        for app in argocd.get("applications", []):
            if not isinstance(app, dict):
                continue
            app_name = str(app.get("name", "argocd-app"))
            proj = str(app.get("project", "default"))
            if proj == "default":
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-005"],
                        resource=f"argocd:application/{app_name}",
                        message=f"ArgoCD Application '{app_name}' uses the unrestricted 'default' AppProject.",
                        artifact_uri=artifact_uri,
                        evidence={"application": app_name, "project": proj},
                    )
                )
        for project in argocd.get("app_projects", []):
            if not isinstance(project, dict):
                continue
            p_name = str(project.get("name", "argocd-project"))
            repos = project.get("source_repos", project.get("sourceRepos", []))
            if isinstance(repos, list) and any(str(r).strip() == "*" for r in repos):
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-K8S-006"],
                        resource=f"argocd:appproject/{p_name}",
                        message=f"ArgoCD AppProject '{p_name}' permits wildcard sourceRepos=['*'].",
                        artifact_uri=artifact_uri,
                        evidence={"app_project": p_name, "source_repos": repos},
                    )
                )

    # ENT-K8S-008 & ENT-K8S-009: CI Runners & SLSA Provenance
    ci_cd = data.get("ci_cd", {})
    if isinstance(ci_cd, dict):
        runners = ci_cd.get("runners", [])
        if isinstance(runners, list):
            for runner in runners:
                if not isinstance(runner, dict):
                    continue
                r_name = str(runner.get("name", "ci-runner"))
                if bool(runner.get("privileged_dind", False)) or bool(runner.get("docker_sock_mounted", False)):
                    findings.append(
                        make_finding(
                            _RULE_BY_ID["ENT-K8S-008"],
                            resource=f"ci:runner/{r_name}",
                            message=f"CI runner '{r_name}' runs privileged DinD or mounts /var/run/docker.sock.",
                            artifact_uri=artifact_uri,
                            evidence={
                                "runner": r_name,
                                "privileged_dind": bool(runner.get("privileged_dind", False)),
                                "docker_sock_mounted": bool(runner.get("docker_sock_mounted", False)),
                            },
                        )
                    )

        slsa_level = ci_cd.get("slsa_verified_level", 0)
        slsa_gate = bool(ci_cd.get("slsa_admission_gate_enabled", False))
        if (not slsa_gate) or (not isinstance(slsa_level, int)) or slsa_level < 3:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-K8S-009"],
                    resource="ci:slsa-provenance-gate",
                    message=f"SLSA Level 3 provenance verification gate is not enforced (enabled={slsa_gate}, level={slsa_level}).",
                    artifact_uri=artifact_uri,
                    evidence={"slsa_admission_gate_enabled": slsa_gate, "slsa_verified_level": slsa_level},
                )
            )

    return summarize_domain(DOMAIN_NAME, K8S_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return K8S_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_k8s_gitops,
            "Domain 2: Kubernetes, SLSA Supply Chain & ArgoCD GitOps Auditor (ENT-K8S-001..010)",
        )
    )
