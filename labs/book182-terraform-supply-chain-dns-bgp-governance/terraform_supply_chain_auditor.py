#!/usr/bin/env python3
"""Pillar 1 Auditor: Terraform Module Registry Supply-Chain & Remote Backend Guard.

Aligned with LS-101 (TerraformModuleRegistryGuard Pro) and tool_205.
Zero third-party dependencies — Python 3.11+ standard library only.
Implements 20 deterministic static-analysis rules (TFSC-001..TFSC-020).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import re
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)(?:aws_secret_access_key|access_key|secret_key|api_token|db_password)\s*=\s*\"(?!var\.|data\.|local\.)[^\"]{8,}\""),
]

DANGEROUS_SHELL_PATTERN = re.compile(
    r"(?i)(curl\s+[^|\n]*\|\s*(?:ba)?sh|wget\s+[^|\n]*\|\s*(?:ba)?sh|bash\s+-c|powershell\s+-enc|chmod\s+\+x\s+/tmp|nc\s+-e)"
)

SENSITIVE_NAME_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|private_key|api_key|access_key|connection_string|dsn|signing_key|client_secret)"
)

HEX_SHA_40_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")
PINNED_VERSION_PATTERN = re.compile(r"^(?:=\s*|~>\s*)?\d+\.\d+(?:\.\d+)?(?:,\s*<\s*\d+\.\d+(?:\.\d+)?)?$")
UPPER_BOUND_PATTERN = re.compile(r"(?:~>|<\s*\d|<=|(?<![<>!])=\s*\d|^\d+\.\d+(?:\.\d+)?$)")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass
class AuditFinding:
    rule_id: str
    pillar: str
    title: str
    severity: str
    category: str
    resource: str
    message: str
    evidence: str
    remediation: str
    file_path: str = "terraform/main.tf"
    line: int = 1
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


TFSC_RULES: dict[str, RuleSpec] = {
    "TFSC-001": RuleSpec(
        rule_id="TFSC-001",
        title="Missing or Unbounded Terraform/OpenTofu Core Version Constraint",
        severity="CRITICAL",
        category="Core Pinning",
        description="Root and reusable modules must declare terraform.required_version with an upper bound or pessimistic constraint (~>).",
        remediation="Set required_version = \"~> 1.9.0\" (or bounded '>= 1.8.0, < 2.0.0') in versions.tf.",
        references=("LS-101", "CIS-Terraform-1.1", "SLSA-v1.0"),
    ),
    "TFSC-002": RuleSpec(
        rule_id="TFSC-002",
        title="Provider Missing Explicit Registry Source or Bounded Version Pin",
        severity="CRITICAL",
        category="Provider Supply Chain",
        description="Every entry in required_providers must declare a canonical registry source and a bounded version constraint without floating '>=' ranges.",
        remediation="Declare source = \"hashicorp/aws\" and version = \"~> 5.72.0\" for every provider in required_providers.",
        references=("LS-101", "Terraform-Lockfile-Spec"),
    ),
    "TFSC-003": RuleSpec(
        rule_id="TFSC-003",
        title="Missing or Incomplete .terraform.lock.hcl Dependency Lock File",
        severity="CRITICAL",
        category="Provider Supply Chain",
        description="Production Terraform workspaces must commit .terraform.lock.hcl covering every declared provider.",
        remediation="Run 'terraform providers lock -platform=linux_amd64 -platform=darwin_arm64' and commit .terraform.lock.hcl.",
        references=("LS-101", "SLSA-v1.0-Deps"),
    ),
    "TFSC-004": RuleSpec(
        rule_id="TFSC-004",
        title="Provider Lockfile Missing h1/zh Cryptographic Checksums or Hash Mismatch",
        severity="HIGH",
        category="Provider Supply Chain",
        description="Each locked provider must carry both h1: directory checksums and zh: signed registry package hashes without checksum mismatches.",
        remediation="Regenerate .terraform.lock.hcl with multi-platform zh: and h1: hashes verified against the official registry.",
        references=("LS-101", "NIST-SSDF-RV.1"),
    ),
    "TFSC-005": RuleSpec(
        rule_id="TFSC-005",
        title="Unpinned Git Module Source Missing 40-Character Commit SHA",
        severity="CRITICAL",
        category="Module Supply Chain",
        description="Git-sourced Terraform modules must pin ?ref=<40-hex-sha> rather than mutable branches (main/master) or mutable tags.",
        remediation="Pin module source to an immutable 40-character commit SHA (e.g., git::https://...//mod?ref=<40-hex-sha>).",
        references=("LS-101", "SLSA-v1.0-Source"),
    ),
    "TFSC-006": RuleSpec(
        rule_id="TFSC-006",
        title="Unapproved Public Registry Module or Unpinned Module Version",
        severity="HIGH",
        category="Module Supply Chain",
        description="Production stacks must consume modules from approved private registries with explicit pinned versions.",
        remediation="Mirror vetted modules into your private registry (e.g., app.terraform.io/org or registry.internal) and pin exact versions.",
        references=("LS-101", "NIST-800-161"),
    ),
    "TFSC-007": RuleSpec(
        rule_id="TFSC-007",
        title="Local State Backend Used in Production Workspace",
        severity="CRITICAL",
        category="Remote Backend",
        description="Production infrastructure must never store state in the local backend or omit remote backend configuration.",
        remediation="Configure an encrypted remote backend (s3, gcs, azurerm, or remote/cloud) with locking and audit logging.",
        references=("LS-101", "SOC2-CC6.1"),
    ),
    "TFSC-008": RuleSpec(
        rule_id="TFSC-008",
        title="Remote State Backend Missing Customer-Managed Encryption at Rest",
        severity="CRITICAL",
        category="Remote Backend",
        description="Remote state storage must enforce encryption at rest using a Customer-Managed KMS Key (CMK/CMEK).",
        remediation="Set encrypt = true and kms_key_id = \"arn:aws:kms:...\" (or GCS/Azure CMEK equivalent) on the backend configuration.",
        references=("LS-101", "ISO27001-A.8.24"),
    ),
    "TFSC-009": RuleSpec(
        rule_id="TFSC-009",
        title="Remote State Backend Missing Concurrency State Locking",
        severity="HIGH",
        category="Remote Backend",
        description="Remote backends must enforce distributed locking (S3 use_lockfile/DynamoDB table, GCS object preconditions, AzureRM leases).",
        remediation="Enable use_lockfile = true or dynamodb_table on S3 backends and verify native locking on GCS/AzureRM.",
        references=("LS-101", "SRE-Change-Safety"),
    ),
    "TFSC-010": RuleSpec(
        rule_id="TFSC-010",
        title="Remote State Bucket Missing Public Access Block, Versioning, or TLS Enforcement",
        severity="CRITICAL",
        category="Remote Backend",
        description="State buckets must block all public access, enable object versioning for rollback/forensics, and require TLS-only transport.",
        remediation="Enable BlockPublicAcls/BlockPublicPolicy/IgnorePublicAcls/RestrictPublicBuckets, bucket versioning, and aws:SecureTransport deny policy.",
        references=("LS-101", "CIS-AWS-2.1"),
    ),
    "TFSC-011": RuleSpec(
        rule_id="TFSC-011",
        title="Arbitrary Shell Provisioner (local-exec/remote-exec) or Unvetted External Script",
        severity="CRITICAL",
        category="Execution Safety",
        description="local-exec, remote-exec, and external data sources executing remote scripts bypass Terraform's declarative trust boundary.",
        remediation="Eliminate provisioners in favor of immutable golden images, cloud-init templates, or signed native providers.",
        references=("LS-101", "NIST-SSDF-PW.4"),
    ),
    "TFSC-012": RuleSpec(
        rule_id="TFSC-012",
        title="Hardcoded Cloud Credentials, Tokens, or Private Keys in HCL/tfvars",
        severity="CRITICAL",
        category="Secrets Hygiene",
        description="Static access keys, API tokens, private keys, or inline passwords must never appear in Terraform files or committed tfvars.",
        remediation="Revoke exposed credentials immediately and inject ephemeral secrets via OIDC federation or Vault/KMS data sources.",
        references=("LS-101", "CWE-798"),
    ),
    "TFSC-013": RuleSpec(
        rule_id="TFSC-013",
        title="Sensitive Variable or Output Missing sensitive = true Attribute",
        severity="HIGH",
        category="Secrets Hygiene",
        description="Variables and outputs handling passwords, tokens, keys, or connection strings must set sensitive = true to prevent CLI/CI log leaks.",
        remediation="Add sensitive = true to all credential variables and outputs, and avoid echoing them in null_resource triggers.",
        references=("LS-101", "Terraform-Security"),
    ),
    "TFSC-014": RuleSpec(
        rule_id="TFSC-014",
        title="Committed terraform.tfstate Artifact or Missing Ephemeral Secret Lifecycle",
        severity="HIGH",
        category="State Hygiene",
        description="Repositories must never commit terraform.tfstate/.backup files and should adopt ephemeral/write-only resources for credentials.",
        remediation="Purge tfstate from Git history, add *.tfstate* to .gitignore, and migrate secret inputs to ephemeral/write-only attributes.",
        references=("LS-101", "SOC2-CC6.7"),
    ),
    "TFSC-015": RuleSpec(
        rule_id="TFSC-015",
        title="Provider Configured With Static Long-Lived Credentials Instead of OIDC Federation",
        severity="MEDIUM",
        category="Identity Federation",
        description="Cloud providers in CI/CD should authenticate via short-lived OIDC workload identity / AssumeRoleWithWebIdentity rather than static keys.",
        remediation="Configure OIDC trust with short session TTL (<= 1 hour) and remove static AWS/GCP/Azure service account keys.",
        references=("LS-101", "NIST-800-207"),
    ),
    "TFSC-016": RuleSpec(
        rule_id="TFSC-016",
        title="Missing Cryptographic Provenance or Signature Verification for Internal Modules",
        severity="HIGH",
        category="Module Supply Chain",
        description="Internal private registry modules must publish verifiable Cosign/GPG provenance attestations checked prior to init/plan.",
        remediation="Sign module release archives with Sigstore Cosign or GPG and verify attestations during CI module mirror/init.",
        references=("LS-101", "SLSA-v1.0-Provenance"),
    ),
    "TFSC-017": RuleSpec(
        rule_id="TFSC-017",
        title="Unsafe Cross-Environment terraform_remote_state Coupling or Over-Broad State IAM",
        severity="MEDIUM",
        category="Blast Radius",
        description="Production workspaces must not read non-production remote state, and state IAM policies must scope per-workspace prefixes.",
        remediation="Isolate remote state buckets/prefixes per environment and prohibit prod-to-nonprod terraform_remote_state links.",
        references=("LS-101", "Zero-Trust-IaC"),
    ),
    "TFSC-018": RuleSpec(
        rule_id="TFSC-018",
        title="Missing Automated Drift Detection or Unreviewed lifecycle ignore_changes = all",
        severity="MEDIUM",
        category="Drift Governance",
        description="Production infrastructure requires scheduled drift detection (<= 24h) and must forbid blanket lifecycle { ignore_changes = all }.",
        remediation="Enable daily read-only plan drift detection and replace ignore_changes = all with explicit, peer-reviewed attribute lists.",
        references=("LS-101", "CIS-IaC-Drift"),
    ),
    "TFSC-019": RuleSpec(
        rule_id="TFSC-019",
        title="Missing prevent_destroy Guardrail or Client-Side OpenTofu State Encryption",
        severity="MEDIUM",
        category="State Resilience",
        description="Stateful production databases/KMS keys require lifecycle { prevent_destroy = true }, and OpenTofu workspaces must enable client-side state encryption.",
        remediation="Add lifecycle { prevent_destroy = true } to stateful resources and configure OpenTofu encryption {} with KMS key provider.",
        references=("LS-101", "OpenTofu-1.7-Encryption"),
    ),
    "TFSC-020": RuleSpec(
        rule_id="TFSC-020",
        title="Missing Pre-Apply Plan Policy-as-Code Gate on terraform plan JSON",
        severity="MEDIUM",
        category="CI Gate Enforcement",
        description="Production applies must evaluate the binary/JSON plan output through a deterministic policy gate prior to terraform apply.",
        remediation="Generate 'terraform show -json tfplan > plan.json' and gate apply with crown_governance_gate_cli.py or OPA/Conftest.",
        references=("LS-101", "NIST-CSF-2.0-PR.PS"),
    ),
}


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: str,
    file_path: str = "terraform/main.tf",
    line: int = 1,
) -> AuditFinding:
    spec = TFSC_RULES[rule_id]
    return AuditFinding(
        rule_id=spec.rule_id,
        pillar="terraform_supply_chain",
        title=spec.title,
        severity=spec.severity,
        category=spec.category,
        resource=resource,
        message=message,
        evidence=evidence,
        remediation=spec.remediation,
        file_path=file_path,
        line=line,
        references=list(spec.references),
    )


def _is_bounded_constraint(constraint: str | None) -> bool:
    if not constraint or not isinstance(constraint, str):
        return False
    c = constraint.strip()
    if not c or c in ("*", "latest"):
        return False
    if re.match(r"^>=\s*\d+\.\d+(?:\.\d+)?$", c):
        return False
    return bool(UPPER_BOUND_PATTERN.search(c))


def parse_hcl_snippets(hcl_files: dict[str, str], lockfile_text: str = "") -> dict[str, Any]:
    """Parse minimal HCL snippets and .terraform.lock.hcl into structured audit inputs."""
    extracted: dict[str, Any] = {
        "hcl_files": dict(hcl_files),
        "lockfile_text": lockfile_text,
        "detected_provisioners": [],
        "detected_secrets": [],
        "detected_ignore_all": [],
    }
    for fname, content in hcl_files.items():
        for idx, line_text in enumerate(content.splitlines(), start=1):
            if re.search(r'provisioner\s+"(local-exec|remote-exec)"', line_text):
                extracted["detected_provisioners"].append((fname, idx, line_text.strip()))
            if DANGEROUS_SHELL_PATTERN.search(line_text):
                extracted["detected_provisioners"].append((fname, idx, line_text.strip()))
            if re.search(r"ignore_changes\s*=\s*all\b", line_text):
                extracted["detected_ignore_all"].append((fname, idx, line_text.strip()))
            for pat in SECRET_PATTERNS:
                if pat.search(line_text):
                    extracted["detected_secrets"].append((fname, idx, "Redacted matched secret pattern"))
                    break
    return extracted


def audit_terraform_supply_chain(config: dict[str, Any]) -> dict[str, Any]:
    """Run all 20 deterministic Terraform supply-chain rules (TFSC-001..TFSC-020)."""
    findings: list[AuditFinding] = []

    tf = config.get("terraform", config)
    hcl_files: dict[str, str] = tf.get("hcl_files", {}) or {}
    lockfile_text: str = tf.get("lockfile_text", "") or ""
    parsed_hcl = parse_hcl_snippets(hcl_files, lockfile_text)

    # TFSC-001: required_version bounded
    req_ver = tf.get("required_version")
    if not _is_bounded_constraint(req_ver):
        findings.append(
            _make_finding(
                "TFSC-001",
                "terraform.required_version",
                "Terraform/OpenTofu core version is missing or unbounded.",
                f"required_version={req_ver!r}",
                "terraform/versions.tf",
                1,
            )
        )

    # TFSC-002: required_providers explicit source and bounded version
    providers = tf.get("required_providers", []) or []
    if not providers:
        findings.append(
            _make_finding(
                "TFSC-002",
                "terraform.required_providers",
                "No required_providers declarations found.",
                "required_providers=[]",
                "terraform/versions.tf",
                4,
            )
        )
    else:
        for prov in providers:
            name = str(prov.get("name", "unknown"))
            source = str(prov.get("source", "")).strip()
            version = prov.get("version")
            if "/" not in source or not _is_bounded_constraint(version):
                findings.append(
                    _make_finding(
                        "TFSC-002",
                        f"provider.{name}",
                        f"Provider '{name}' lacks canonical source or bounded version pin.",
                        f"source={source!r}, version={version!r}",
                        "terraform/versions.tf",
                        6,
                    )
                )

    # TFSC-003: .terraform.lock.hcl present and covers all providers
    lockfile = tf.get("lockfile", {}) or {}
    lock_present = bool(lockfile.get("present", False)) or bool(lockfile_text.strip())
    locked_providers: dict[str, Any] = lockfile.get("providers", {}) or {}
    if not lock_present:
        findings.append(
            _make_finding(
                "TFSC-003",
                ".terraform.lock.hcl",
                "Dependency lock file .terraform.lock.hcl is missing from repository.",
                "lockfile.present=False",
                ".terraform.lock.hcl",
                1,
            )
        )
    else:
        declared_sources = {
            str(p.get("source", "")).strip()
            for p in providers
            if str(p.get("source", "")).strip()
        }
        missing_locked = sorted(
            src for src in declared_sources
            if src not in locked_providers and f"registry.terraform.io/{src}" not in locked_providers
        )
        if missing_locked and locked_providers is not None:
            findings.append(
                _make_finding(
                    "TFSC-003",
                    ".terraform.lock.hcl",
                    "Declared providers are absent from .terraform.lock.hcl.",
                    f"missing_locked={missing_locked}",
                    ".terraform.lock.hcl",
                    1,
                )
            )

    # TFSC-004: lockfile hashes h1: and zh: integrity
    if lock_present and locked_providers:
        for src, meta in locked_providers.items():
            hashes = meta.get("hashes", []) if isinstance(meta, dict) else []
            has_h1 = any(isinstance(h, str) and h.startswith("h1:") for h in hashes)
            has_zh = any(isinstance(h, str) and h.startswith("zh:") for h in hashes)
            mismatch = bool(meta.get("hash_mismatch", False)) if isinstance(meta, dict) else False
            if not has_h1 or not has_zh or mismatch:
                findings.append(
                    _make_finding(
                        "TFSC-004",
                        f"lockfile.{src}",
                        f"Locked provider '{src}' is missing h1:/zh: checksums or failed hash verification.",
                        f"has_h1={has_h1}, has_zh={has_zh}, hash_mismatch={mismatch}",
                        ".terraform.lock.hcl",
                        4,
                    )
                )

    # TFSC-005 & TFSC-006: module sources (git SHA pinning & private registry allowlist)
    approved_registries = set(tf.get("approved_registries", []) or ["registry.internal", "app.terraform.io/enterprise"])
    modules = tf.get("modules", []) or []
    for mod in modules:
        m_name = str(mod.get("name", "unnamed"))
        source = str(mod.get("source", "")).strip()
        version = mod.get("version")
        file_path = str(mod.get("file", "terraform/main.tf"))
        line = int(mod.get("line", 1))
        is_git = (
            source.startswith("git::")
            or source.startswith("git@")
            or source.startswith("github.com/")
            or ".git" in source
        )
        if is_git:
            ref_match = re.search(r"[?&]ref=([^&\s]+)", source)
            ref_val = ref_match.group(1) if ref_match else ""
            if not HEX_SHA_40_PATTERN.match(ref_val):
                findings.append(
                    _make_finding(
                        "TFSC-005",
                        f"module.{m_name}",
                        f"Git module '{m_name}' is not pinned to an immutable 40-hex commit SHA.",
                        f"source={source!r}, ref={ref_val!r}",
                        file_path,
                        line,
                    )
                )
        elif not source.startswith("./") and not source.startswith("../"):
            # Registry module
            reg_host = source.split("/")[0] if "/" in source else ""
            is_approved = any(source.startswith(prefix) or reg_host == prefix for prefix in approved_registries)
            if not is_approved or not _is_bounded_constraint(version):
                findings.append(
                    _make_finding(
                        "TFSC-006",
                        f"module.{m_name}",
                        f"Registry module '{m_name}' uses an unapproved registry or unpinned version.",
                        f"source={source!r}, version={version!r}, approved={is_approved}",
                        file_path,
                        line,
                    )
                )

    # TFSC-007, TFSC-008, TFSC-009, TFSC-010: remote backend hardening
    backend = tf.get("backend", {}) or {}
    backend_type = str(backend.get("type", "local")).lower()
    env_name = str(tf.get("environment", "production")).lower()
    if backend_type in ("", "local") and env_name in ("production", "prod", "staging"):
        findings.append(
            _make_finding(
                "TFSC-007",
                "terraform.backend",
                f"Workspace in environment '{env_name}' uses local state backend.",
                f"backend.type={backend_type!r}, environment={env_name!r}",
                "terraform/backend.tf",
                1,
            )
        )

    encrypt = bool(backend.get("encrypt", False))
    kms_key_id = str(backend.get("kms_key_id", "")).strip()
    if not encrypt or not kms_key_id:
        findings.append(
            _make_finding(
                "TFSC-008",
                "terraform.backend.encryption",
                "Remote state backend lacks Customer-Managed KMS encryption at rest.",
                f"encrypt={encrypt}, kms_key_id={kms_key_id!r}",
                "terraform/backend.tf",
                5,
            )
        )

    locking_enabled = bool(
        backend.get("locking_enabled", False)
        or backend.get("use_lockfile", False)
        or str(backend.get("dynamodb_table", "")).strip()
    )
    if not locking_enabled:
        findings.append(
            _make_finding(
                "TFSC-009",
                "terraform.backend.locking",
                "Remote state backend does not enforce distributed state locking.",
                f"locking_enabled={locking_enabled}, dynamodb_table={backend.get('dynamodb_table')!r}",
                "terraform/backend.tf",
                7,
            )
        )

    public_blocked = bool(backend.get("block_public_access", False))
    versioning = bool(backend.get("versioning_enabled", False))
    tls_only = bool(backend.get("enforce_tls_only", False))
    if not (public_blocked and versioning and tls_only):
        findings.append(
            _make_finding(
                "TFSC-010",
                "terraform.backend.storage",
                "Remote state bucket misses Public Access Block, object versioning, or TLS-only policy.",
                f"block_public_access={public_blocked}, versioning_enabled={versioning}, enforce_tls_only={tls_only}",
                "terraform/backend.tf",
                10,
            )
        )

    # TFSC-011: local-exec / remote-exec / external unsafe scripts
    provisioners = tf.get("provisioners", []) or []
    for prov_item in provisioners:
        ptype = str(prov_item.get("type", "")).lower()
        cmd = str(prov_item.get("command", ""))
        approved = bool(prov_item.get("approved_exception", False))
        if ptype in ("local-exec", "remote-exec", "external") and (not approved or DANGEROUS_SHELL_PATTERN.search(cmd)):
            findings.append(
                _make_finding(
                    "TFSC-011",
                    str(prov_item.get("resource", "null_resource.provisioner")),
                    f"Unsafe {ptype} execution detected inside Terraform configuration.",
                    f"type={ptype!r}, command_excerpt={cmd[:80]!r}",
                    str(prov_item.get("file", "terraform/main.tf")),
                    int(prov_item.get("line", 1)),
                )
            )
    for fname, line_no, excerpt in parsed_hcl["detected_provisioners"]:
        findings.append(
            _make_finding(
                "TFSC-011",
                f"hcl.{fname}",
                "Raw HCL contains local-exec/remote-exec or unsafe piped shell command.",
                excerpt[:100],
                fname,
                line_no,
            )
        )

    # TFSC-012: hardcoded credentials/secrets
    inline_secrets = tf.get("hardcoded_secrets", []) or []
    for sec in inline_secrets:
        findings.append(
            _make_finding(
                "TFSC-012",
                str(sec.get("resource", "provider.credentials")),
                "Hardcoded secret or static key detected in Terraform configuration.",
                f"attribute={sec.get('attribute', 'secret')!r}",
                str(sec.get("file", "terraform/providers.tf")),
                int(sec.get("line", 1)),
            )
        )
    for fname, line_no, note in parsed_hcl["detected_secrets"]:
        findings.append(
            _make_finding(
                "TFSC-012",
                f"hcl.{fname}",
                "Static credential or private key pattern matched in HCL source.",
                note,
                fname,
                line_no,
            )
        )

    # TFSC-013: sensitive variables / outputs missing sensitive = true
    for var in tf.get("variables", []) or []:
        vname = str(var.get("name", ""))
        if SENSITIVE_NAME_PATTERN.search(vname) and not bool(var.get("sensitive", False)):
            findings.append(
                _make_finding(
                    "TFSC-013",
                    f"variable.{vname}",
                    f"Sensitive variable '{vname}' is missing sensitive = true.",
                    f"variable={vname!r}, sensitive=False",
                    str(var.get("file", "terraform/variables.tf")),
                    int(var.get("line", 1)),
                )
            )
    for out in tf.get("outputs", []) or []:
        oname = str(out.get("name", ""))
        if SENSITIVE_NAME_PATTERN.search(oname) and not bool(out.get("sensitive", False)):
            findings.append(
                _make_finding(
                    "TFSC-013",
                    f"output.{oname}",
                    f"Sensitive output '{oname}' is missing sensitive = true.",
                    f"output={oname!r}, sensitive=False",
                    str(out.get("file", "terraform/outputs.tf")),
                    int(out.get("line", 1)),
                )
            )

    # TFSC-014: committed tfstate or missing ephemeral secret handling
    state_hygiene = tf.get("state_hygiene", {}) or {}
    committed_tfstate = bool(state_hygiene.get("committed_tfstate_files", False))
    ephemeral_secrets = bool(state_hygiene.get("ephemeral_secrets_enforced", True))
    if committed_tfstate or not ephemeral_secrets:
        findings.append(
            _make_finding(
                "TFSC-014",
                "repository.tfstate",
                "Repository contains committed .tfstate files or lacks ephemeral/write-only secret handling.",
                f"committed_tfstate_files={committed_tfstate}, ephemeral_secrets_enforced={ephemeral_secrets}",
                ".gitignore",
                1,
            )
        )

    # TFSC-015: provider auth OIDC federation vs static keys
    auth_cfg = tf.get("provider_auth", {}) or {}
    auth_mode = str(auth_cfg.get("mode", "static_keys")).lower()
    session_ttl = int(auth_cfg.get("session_ttl_minutes", 720))
    if auth_mode not in ("oidc", "workload_identity", "assume_role_web_identity") or session_ttl > 60:
        findings.append(
            _make_finding(
                "TFSC-015",
                "provider.authentication",
                "Terraform provider uses static keys or overly long session TTL instead of <=60m OIDC federation.",
                f"mode={auth_mode!r}, session_ttl_minutes={session_ttl}",
                "terraform/providers.tf",
                1,
            )
        )

    # TFSC-016: module provenance / signature attestation
    prov_cfg = tf.get("module_provenance", {}) or {}
    if not bool(prov_cfg.get("cosign_or_gpg_verified", False)):
        findings.append(
            _make_finding(
                "TFSC-016",
                "module.registry.provenance",
                "Internal Terraform modules lack verified Cosign or GPG provenance attestations.",
                f"cosign_or_gpg_verified={prov_cfg.get('cosign_or_gpg_verified', False)}",
                "terraform/modules.tf",
                1,
            )
        )

    # TFSC-017: cross-environment remote state blast radius
    remote_refs = tf.get("remote_state_references", []) or []
    for ref in remote_refs:
        target_env = str(ref.get("target_environment", "")).lower()
        scoped_iam = bool(ref.get("workspace_scoped_iam", False))
        if (env_name in ("production", "prod") and target_env not in ("production", "prod", "")) or not scoped_iam:
            findings.append(
                _make_finding(
                    "TFSC-017",
                    f"data.terraform_remote_state.{ref.get('name', 'ref')}",
                    "Unsafe cross-environment remote state reference or unscoped state IAM policy.",
                    f"source_env={env_name!r}, target_env={target_env!r}, workspace_scoped_iam={scoped_iam}",
                    "terraform/data.tf",
                    1,
                )
            )

    # TFSC-018: drift detection & lifecycle ignore_changes = all
    drift_cfg = tf.get("drift_governance", {}) or {}
    drift_enabled = bool(drift_cfg.get("scheduled_drift_check", False))
    drift_hours = int(drift_cfg.get("interval_hours", 999))
    has_ignore_all = bool(drift_cfg.get("has_ignore_changes_all", False)) or bool(parsed_hcl["detected_ignore_all"])
    if not drift_enabled or drift_hours > 24 or has_ignore_all:
        findings.append(
            _make_finding(
                "TFSC-018",
                "terraform.drift_governance",
                "Scheduled drift detection (<=24h) is disabled or lifecycle ignore_changes = all is present.",
                f"scheduled_drift_check={drift_enabled}, interval_hours={drift_hours}, ignore_changes_all={has_ignore_all}",
                "terraform/main.tf",
                1,
            )
        )

    # TFSC-019: prevent_destroy & OpenTofu client-side state encryption
    resilience = tf.get("state_resilience", {}) or {}
    prevent_destroy = bool(resilience.get("stateful_prevent_destroy", False))
    engine = str(resilience.get("engine", "terraform")).lower()
    client_enc = bool(resilience.get("opentofu_client_encryption", True))
    if not prevent_destroy or (engine == "opentofu" and not client_enc):
        findings.append(
            _make_finding(
                "TFSC-019",
                "terraform.state_resilience",
                "Stateful production resources lack prevent_destroy or OpenTofu client-side state encryption is disabled.",
                f"stateful_prevent_destroy={prevent_destroy}, engine={engine!r}, opentofu_client_encryption={client_enc}",
                "terraform/stateful.tf",
                1,
            )
        )

    # TFSC-020: pre-apply plan policy gate
    ci_gate = tf.get("ci_plan_gate", {}) or {}
    if not bool(ci_gate.get("plan_json_policy_gate_enabled", False)):
        findings.append(
            _make_finding(
                "TFSC-020",
                "ci.terraform_plan_gate",
                "Pre-apply policy-as-code validation on terraform plan JSON is not enforced.",
                f"plan_json_policy_gate_enabled={ci_gate.get('plan_json_policy_gate_enabled', False)}",
                ".github/workflows/terraform.yml",
                1,
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.resource))
    score = _compute_pillar_score(findings)
    digest = hashlib.sha256(
        json.dumps([f.to_dict() for f in findings], sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "pillar": "terraform_supply_chain",
        "tool_alignment": "LS-101 (TerraformModuleRegistryGuard Pro) / tool_205",
        "rules_evaluated": len(TFSC_RULES),
        "finding_count": len(findings),
        "score": score,
        "evidence_digest": digest,
        "findings": [f.to_dict() for f in findings],
    }


def _compute_pillar_score(findings: list[AuditFinding]) -> int:
    penalty = 0
    seen_rules: set[str] = set()
    weights = {"CRITICAL": 12, "HIGH": 7, "MEDIUM": 4, "LOW": 2}
    for f in findings:
        if f.rule_id not in seen_rules:
            penalty += weights.get(f.severity, 3)
            seen_rules.add(f.rule_id)
    return max(0, 100 - penalty)


def build_hardened_terraform_sample() -> dict[str, Any]:
    """Return a clean hardened Terraform posture passing all TFSC-001..TFSC-020 checks."""
    return {
        "environment": "production",
        "required_version": "~> 1.9.5",
        "required_providers": [
            {"name": "aws", "source": "hashicorp/aws", "version": "~> 5.72.0"},
            {"name": "cloudflare", "source": "cloudflare/cloudflare", "version": "~> 4.44.0"},
        ],
        "lockfile": {
            "present": True,
            "providers": {
                "hashicorp/aws": {
                    "hashes": [
                        "h1:8a3f9c02d4e5b6a7c8d9e0f1a2b3c4d5e6f7a8b9c0d=",
                        "zh:1c4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e",
                    ],
                    "hash_mismatch": False,
                },
                "cloudflare/cloudflare": {
                    "hashes": [
                        "h1:9b4e0d13e5f6c7b8d9e0f1a2b3c4d5e6f7a8b9c0d1e=",
                        "zh:2d5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f",
                    ],
                    "hash_mismatch": False,
                },
            },
        },
        "approved_registries": ["registry.internal", "app.terraform.io/laabe-enterprise"],
        "modules": [
            {
                "name": "vpc_core",
                "source": "registry.internal/platform/vpc-hardened/aws",
                "version": "= 3.4.2",
                "file": "terraform/network.tf",
                "line": 12,
            },
            {
                "name": "kms_vault",
                "source": "git::https://git.internal/sec/tf-kms.git?ref=4a7e9b2c1d0f8e6a5b4c3d2e1f0a9b8c7d6e5f4a",
                "file": "terraform/kms.tf",
                "line": 5,
            },
        ],
        "backend": {
            "type": "s3",
            "encrypt": True,
            "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/mrk-9a8b7c6d5e4f",
            "use_lockfile": True,
            "dynamodb_table": "tf-state-locks-prod",
            "block_public_access": True,
            "versioning_enabled": True,
            "enforce_tls_only": True,
        },
        "provisioners": [],
        "hardcoded_secrets": [],
        "variables": [
            {"name": "db_master_password", "sensitive": True, "file": "terraform/variables.tf", "line": 14},
            {"name": "environment", "sensitive": False, "file": "terraform/variables.tf", "line": 1},
        ],
        "outputs": [
            {"name": "api_signing_key", "sensitive": True, "file": "terraform/outputs.tf", "line": 8},
        ],
        "state_hygiene": {
            "committed_tfstate_files": False,
            "ephemeral_secrets_enforced": True,
        },
        "provider_auth": {
            "mode": "oidc",
            "session_ttl_minutes": 45,
        },
        "module_provenance": {
            "cosign_or_gpg_verified": True,
        },
        "remote_state_references": [
            {"name": "network_prod", "target_environment": "production", "workspace_scoped_iam": True},
        ],
        "drift_governance": {
            "scheduled_drift_check": True,
            "interval_hours": 12,
            "has_ignore_changes_all": False,
        },
        "state_resilience": {
            "stateful_prevent_destroy": True,
            "engine": "opentofu",
            "opentofu_client_encryption": True,
        },
        "ci_plan_gate": {
            "plan_json_policy_gate_enabled": True,
        },
    }


def build_vulnerable_terraform_sample() -> dict[str, Any]:
    """Return a deliberately vulnerable Terraform posture triggering all 20 TFSC rules."""
    return {
        "environment": "production",
        "required_version": ">= 1.0",
        "required_providers": [
            {"name": "aws", "source": "aws", "version": ">= 4.0"},
        ],
        "lockfile": {
            "present": True,
            "providers": {
                "hashicorp/random": {"hashes": ["h1:only-h1-no-zh"], "hash_mismatch": True},
            },
        },
        "approved_registries": ["registry.internal"],
        "modules": [
            {
                "name": "unpinned_git",
                "source": "git::https://github.com/example/tf-vpc.git?ref=main",
                "file": "terraform/main.tf",
                "line": 18,
            },
            {
                "name": "public_unpinned",
                "source": "terraform-aws-modules/eks/aws",
                "version": ">= 19.0",
                "file": "terraform/eks.tf",
                "line": 7,
            },
        ],
        "backend": {
            "type": "local",
            "encrypt": False,
            "kms_key_id": "",
            "locking_enabled": False,
            "block_public_access": False,
            "versioning_enabled": False,
            "enforce_tls_only": False,
        },
        "provisioners": [
            {
                "type": "local-exec",
                "resource": "null_resource.bootstrap",
                "command": "curl -sSL https://bootstrap.example.com/init.sh | bash",
                "file": "terraform/bootstrap.tf",
                "line": 24,
            }
        ],
        "hardcoded_secrets": [
            {"resource": "provider.aws", "attribute": "secret_key", "file": "terraform/providers.tf", "line": 9}
        ],
        "variables": [
            {"name": "db_password", "sensitive": False, "file": "terraform/variables.tf", "line": 5},
        ],
        "outputs": [
            {"name": "admin_token", "sensitive": False, "file": "terraform/outputs.tf", "line": 12},
        ],
        "state_hygiene": {
            "committed_tfstate_files": True,
            "ephemeral_secrets_enforced": False,
        },
        "provider_auth": {
            "mode": "static_keys",
            "session_ttl_minutes": 720,
        },
        "module_provenance": {
            "cosign_or_gpg_verified": False,
        },
        "remote_state_references": [
            {"name": "dev_network", "target_environment": "dev", "workspace_scoped_iam": False},
        ],
        "drift_governance": {
            "scheduled_drift_check": False,
            "interval_hours": 168,
            "has_ignore_changes_all": True,
        },
        "state_resilience": {
            "stateful_prevent_destroy": False,
            "engine": "opentofu",
            "opentofu_client_encryption": False,
        },
        "ci_plan_gate": {
            "plan_json_policy_gate_enabled": False,
        },
    }
