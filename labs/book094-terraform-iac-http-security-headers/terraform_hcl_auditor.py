#!/usr/bin/env python3
"""Zero-Dependency Terraform HCL2 Static Security Auditor.

Provides a pure Python 3.11+ HCL2 lexer, recursive-descent AST parser,
cross-file variable/local resolver, 22 production IaC security rules
(TFSEC-001 through TFSEC-022), inline suppression governance, deterministic
risk scoring, and JSON / Markdown / SARIF 2.1.0 reporting.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B terraform_hcl_auditor.py <path> [options]

Exit codes:
    0 - Policy check passed (no unsuppressed findings >= --fail-on threshold)
    1 - Policy violation detected
    2 - Input I/O error or HCL2 syntax error
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import date
from enum import Enum
import json
from pathlib import Path
import re
import sys
from typing import Any

TOOL_NAME = "TerraformGuard-ZeroDep"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


class Severity(str, Enum):
    """Normalized severity levels for IaC security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
}

SEVERITY_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

SEVERITY_CVSS_HINT: dict[Severity, str] = {
    Severity.CRITICAL: "9.1",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "2.5",
}


class HclSyntaxError(Exception):
    """Raised when an HCL2 file cannot be lexed or parsed."""

    def __init__(self, message: str, file_path: str = "<memory>", line: int = 1, col: int = 1) -> None:
        self.file_path = file_path
        self.line = line
        self.col = col
        super().__init__(f"{file_path}:{line}:{col}: {message}")


@dataclass(frozen=True)
class Token:
    """Single lexical token from an HCL2 source stream."""

    kind: str
    value: Any
    line: int
    col: int
    raw: str = ""


@dataclass(frozen=True)
class SuppressionDirective:
    """Inline suppression annotation parsed from `# tfguard:ignore ...`."""

    rule_ids: tuple[str, ...]
    line: int
    reason: str = ""
    expires: str = ""
    raw: str = ""

    def matches(self, rule_id: str) -> bool:
        return "*" in self.rule_ids or rule_id in self.rule_ids

    def is_expired(self, reference_date: date | None = None) -> bool:
        if not self.expires:
            return False
        try:
            exp_date = date.fromisoformat(self.expires)
        except ValueError:
            return False
        ref = reference_date or date.today()
        return ref > exp_date


@dataclass(frozen=True)
class HclExpression:
    """Represents an unevaluated HCL2 expression string (references, functions, math)."""

    raw: str
    line: int


@dataclass
class HclAttribute:
    """Attribute assignment (`name = value`) inside an HCL2 body."""

    name: str
    value: Any
    line: int
    raw_expr: str = ""


@dataclass
class HclBlock:
    """Structured HCL2 block (`type "label1" "label2" { ... }`)."""

    block_type: str
    labels: list[str]
    attributes: dict[str, HclAttribute] = field(default_factory=dict)
    blocks: list[HclBlock] = field(default_factory=list)
    line: int = 1
    end_line: int = 1
    source_file: str = "<memory>"

    @property
    def address(self) -> str:
        """Return canonical Terraform-style address for this block."""
        if self.block_type in ("resource", "data") and len(self.labels) >= 2:
            prefix = "data." if self.block_type == "data" else ""
            return f"{prefix}{self.labels[0]}.{self.labels[1]}"
        if self.labels:
            return f"{self.block_type}.{'.'.join(self.labels)}"
        return self.block_type

    def get_attr(self, name: str, default: Any = None) -> Any:
        attr = self.attributes.get(name)
        return attr.value if attr is not None else default

    def get_attr_line(self, name: str) -> int:
        attr = self.attributes.get(name)
        return attr.line if attr is not None else self.line

    def child_blocks(self, block_type: str) -> list[HclBlock]:
        return [b for b in self.blocks if b.block_type == block_type]


@dataclass
class HclDocument:
    """Parsed representation of a single `.tf` or `.tf.json` file."""

    source_file: str
    blocks: list[HclBlock] = field(default_factory=list)
    attributes: dict[str, HclAttribute] = field(default_factory=dict)
    suppressions: list[SuppressionDirective] = field(default_factory=list)


@dataclass(frozen=True)
class RuleDefinition:
    """Static metadata describing an IaC security rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    cloud_provider: str
    description: str
    remediation: str


@dataclass
class AuditFinding:
    """Concrete security finding emitted by the auditor."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    suppressed: bool = False
    suppression_reason: str = ""
    suppression_line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "resource": self.resource,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
            "suppression_line": self.suppression_line,
        }


@dataclass
class AuditReport:
    """Complete deterministic audit report for a Terraform project or file."""

    target: str
    files_scanned: list[str]
    resources_scanned: int
    findings: list[AuditFinding]
    suppressed_findings: list[AuditFinding]
    score: int
    grade: str
    severity_counts: dict[str, int]
    passed: bool
    fail_on: Severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "files_scanned": self.files_scanned,
            "resources_scanned": self.resources_scanned,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "fail_on": self.fail_on.value,
            "severity_counts": self.severity_counts,
            "active_findings_count": len(self.findings),
            "suppressed_findings_count": len(self.suppressed_findings),
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
        }


# ---------------------------------------------------------------------------
# Rule Catalog (22 Production Rules: TFSEC-001 through TFSEC-022)
# ---------------------------------------------------------------------------

RULE_CATALOG: dict[str, RuleDefinition] = {
    "TFSEC-001": RuleDefinition(
        rule_id="TFSEC-001",
        title="AWS S3 Bucket Public ACL Enabled",
        severity=Severity.CRITICAL,
        category="Storage Access Control",
        cloud_provider="AWS",
        description="S3 bucket or bucket ACL grants public or authenticated-users read/write access.",
        remediation="Set `acl = \"private\"` or disable ACLs with `object_ownership = \"BucketOwnerEnforced\"`.",
    ),
    "TFSEC-002": RuleDefinition(
        rule_id="TFSEC-002",
        title="AWS S3 Bucket Missing Full Public Access Block",
        severity=Severity.HIGH,
        category="Storage Access Control",
        cloud_provider="AWS",
        description="S3 bucket lacks an `aws_s3_bucket_public_access_block` with all four protection flags enabled.",
        remediation="Attach `aws_s3_bucket_public_access_block` with `block_public_acls`, `block_public_policy`, `ignore_public_acls`, and `restrict_public_buckets` all set to `true`.",
    ),
    "TFSEC-003": RuleDefinition(
        rule_id="TFSEC-003",
        title="AWS S3 Bucket Missing Server-Side Encryption",
        severity=Severity.HIGH,
        category="Data Protection",
        cloud_provider="AWS",
        description="S3 bucket does not declare explicit server-side encryption (AES256 or aws:kms).",
        remediation="Configure `aws_s3_bucket_server_side_encryption_configuration` using `aws:kms` with a customer-managed KMS key.",
    ),
    "TFSEC-004": RuleDefinition(
        rule_id="TFSEC-004",
        title="AWS S3 Bucket Versioning Disabled or Unconfigured",
        severity=Severity.MEDIUM,
        category="Data Resilience",
        cloud_provider="AWS",
        description="S3 bucket does not explicitly enable object versioning to protect against accidental deletion or ransomware.",
        remediation="Add an `aws_s3_bucket_versioning` resource with `versioning_configuration { status = \"Enabled\" }`.",
    ),
    "TFSEC-005": RuleDefinition(
        rule_id="TFSEC-005",
        title="AWS Security Group Unrestricted Administrative Port Ingress (SSH/RDP)",
        severity=Severity.CRITICAL,
        category="Network Exposure",
        cloud_provider="AWS",
        description="Security group allows ingress from `0.0.0.0/0` or `::/0` to administrative port 22 (SSH) or 3389 (RDP).",
        remediation="Restrict ingress CIDR blocks to corporate bastion/VPN ranges or use AWS Systems Manager Session Manager.",
    ),
    "TFSEC-006": RuleDefinition(
        rule_id="TFSEC-006",
        title="AWS Security Group Unrestricted All-Ports Ingress",
        severity=Severity.CRITICAL,
        category="Network Exposure",
        cloud_provider="AWS",
        description="Security group permits ingress from `0.0.0.0/0` or `::/0` across all protocols or all TCP/UDP ports.",
        remediation="Replace wildcard protocol (`-1`) or full port range (`0-65535`) with least-privilege ports and explicit source CIDR/security groups.",
    ),
    "TFSEC-007": RuleDefinition(
        rule_id="TFSEC-007",
        title="AWS RDS Instance or Cluster Storage Unencrypted",
        severity=Severity.HIGH,
        category="Data Protection",
        cloud_provider="AWS",
        description="RDS database instance or cluster does not enable encryption at rest (`storage_encrypted = true`).",
        remediation="Set `storage_encrypted = true` and specify a managed `kms_key_id`.",
    ),
    "TFSEC-008": RuleDefinition(
        rule_id="TFSEC-008",
        title="AWS RDS Database Publicly Accessible",
        severity=Severity.CRITICAL,
        category="Network Exposure",
        cloud_provider="AWS",
        description="RDS database instance has `publicly_accessible = true`, exposing the database endpoint to the public internet.",
        remediation="Set `publicly_accessible = false` and deploy the database exclusively inside isolated private VPC subnets.",
    ),
    "TFSEC-009": RuleDefinition(
        rule_id="TFSEC-009",
        title="AWS EBS Volume or EC2 Block Device Unencrypted",
        severity=Severity.HIGH,
        category="Data Protection",
        cloud_provider="AWS",
        description="EBS volume or EC2 instance block device does not enable encryption at rest (`encrypted = true`).",
        remediation="Set `encrypted = true` on all `aws_ebs_volume`, `root_block_device`, and `ebs_block_device` definitions.",
    ),
    "TFSEC-010": RuleDefinition(
        rule_id="TFSEC-010",
        title="AWS IAM Policy Grants Wildcard Administrative Privileges",
        severity=Severity.CRITICAL,
        category="Identity & Access Management",
        cloud_provider="AWS",
        description="IAM policy statement allows wildcard actions (`*` or `*:*`) across wildcard resources (`*`).",
        remediation="Scope `Action` to specific least-privilege API operations and restrict `Resource` to exact ARNs.",
    ),
    "TFSEC-011": RuleDefinition(
        rule_id="TFSEC-011",
        title="Hardcoded Secret, Credential, or Private Key in HCL",
        severity=Severity.CRITICAL,
        category="Secrets Management",
        cloud_provider="Multi-Cloud",
        description="Source HCL embeds a hardcoded cloud access key, private key block, or literal secret value.",
        remediation="Remove literal secrets from source control; inject credentials via `sensitive = true` variables or a secret manager data source.",
    ),
    "TFSEC-012": RuleDefinition(
        rule_id="TFSEC-012",
        title="AWS CloudTrail Log Validation or Multi-Region Trail Disabled",
        severity=Severity.HIGH,
        category="Audit & Logging",
        cloud_provider="AWS",
        description="CloudTrail trail does not enable cryptographic log file validation or multi-region event capture.",
        remediation="Set `enable_log_file_validation = true` and `is_multi_region_trail = true` on `aws_cloudtrail`.",
    ),
    "TFSEC-013": RuleDefinition(
        rule_id="TFSEC-013",
        title="AWS KMS Key Automatic Rotation Disabled",
        severity=Severity.MEDIUM,
        category="Cryptographic Hygiene",
        cloud_provider="AWS",
        description="Customer-managed KMS key does not enable annual automatic cryptographic key rotation.",
        remediation="Set `enable_key_rotation = true` on symmetric `aws_kms_key` resources.",
    ),
    "TFSEC-014": RuleDefinition(
        rule_id="TFSEC-014",
        title="AWS EC2 Instance Does Not Enforce IMDSv2",
        severity=Severity.HIGH,
        category="Compute Hardening",
        cloud_provider="AWS",
        description="EC2 instance or launch template does not require IMDSv2 session tokens (`http_tokens = \"required\"`).",
        remediation="Configure `metadata_options { http_endpoint = \"enabled\" http_tokens = \"required\" }`.",
    ),
    "TFSEC-015": RuleDefinition(
        rule_id="TFSEC-015",
        title="Terraform required_version Constraint Missing or Unbounded",
        severity=Severity.MEDIUM,
        category="Supply-Chain Governance",
        cloud_provider="Multi-Cloud",
        description="Terraform configuration block omits `required_version` or uses an unpinned wildcard constraint.",
        remediation="Pin Terraform core in `terraform { required_version = \"~> 1.9.0\" }` or an explicit upper-bounded range.",
    ),
    "TFSEC-016": RuleDefinition(
        rule_id="TFSEC-016",
        title="Terraform Provider Version Constraint Missing or Unpinned",
        severity=Severity.MEDIUM,
        category="Supply-Chain Governance",
        cloud_provider="Multi-Cloud",
        description="Provider inside `required_providers` lacks a version constraint or uses wildcard `*`.",
        remediation="Specify a pessimistic constraint such as `version = \"~> 5.70\"` alongside a committed `.terraform.lock.hcl`.",
    ),
    "TFSEC-017": RuleDefinition(
        rule_id="TFSEC-017",
        title="Terraform Remote State Backend Lacks Encryption or Transport Security",
        severity=Severity.HIGH,
        category="State Security",
        cloud_provider="Multi-Cloud",
        description="Remote state backend (`s3` without `encrypt = true` or `http` over plaintext `http://`) risks state exposure.",
        remediation="Set `encrypt = true` (and `kms_key_id`) on S3 backends, and use HTTPS-only endpoints for remote state.",
    ),
    "TFSEC-018": RuleDefinition(
        rule_id="TFSEC-018",
        title="Azure Storage Account Weak Transport Security",
        severity=Severity.HIGH,
        category="Data Protection",
        cloud_provider="Azure",
        description="Azure Storage Account disables HTTPS-only traffic or permits deprecated TLS 1.0/1.1 protocols.",
        remediation="Set `https_traffic_only_enabled = true` (or `enable_https_traffic_only = true`) and `min_tls_version = \"TLS1_2\"`.",
    ),
    "TFSEC-019": RuleDefinition(
        rule_id="TFSEC-019",
        title="GCP Compute Firewall Unrestricted Public Ingress",
        severity=Severity.CRITICAL,
        category="Network Exposure",
        cloud_provider="GCP",
        description="GCP firewall rule permits `0.0.0.0/0` or `::/0` ingress to SSH (22), RDP (3389), or all ports.",
        remediation="Restrict `source_ranges` to IAP proxy range (`35.235.240.0/20`) or private corporate CIDRs.",
    ),
    "TFSEC-020": RuleDefinition(
        rule_id="TFSEC-020",
        title="Terraform Module Source Unpinned or Over Plaintext HTTP",
        severity=Severity.HIGH,
        category="Supply-Chain Governance",
        cloud_provider="Multi-Cloud",
        description="External module references unpinned Git/registry code or downloads over unencrypted `http://`.",
        remediation="Pin registry modules with `version = \"...\"` and pin Git sources with an immutable commit SHA `?ref=<sha>` over HTTPS.",
    ),
    "TFSEC-021": RuleDefinition(
        rule_id="TFSEC-021",
        title="AWS S3 Bucket Policy Allows Wildcard Principal Without Condition",
        severity=Severity.HIGH,
        category="Storage Access Control",
        cloud_provider="AWS",
        description="S3 bucket policy grants `Allow` to `Principal: \"*\"` without a restricting `Condition` block.",
        remediation="Restrict `Principal` to explicit IAM/Account ARNs or require strict `aws:SourceArn` / `aws:SourceAccount` conditions.",
    ),
    "TFSEC-022": RuleDefinition(
        rule_id="TFSEC-022",
        title="AWS Security Group Unrestricted All-Traffic Egress",
        severity=Severity.LOW,
        category="Network Exposure",
        cloud_provider="AWS",
        description="Security group allows unrestricted egress (`0.0.0.0/0` or `::/0`) across all protocols (`-1`).",
        remediation="Restrict egress rules to explicit VPC endpoints, internal CIDRs, or required HTTPS (443) destinations.",
    ),
}


# ---------------------------------------------------------------------------
# Suppression Directive Parser
# ---------------------------------------------------------------------------

_SUPPRESSION_RE = re.compile(
    r"tfguard\s*:\s*ignore\s+([A-Za-z0-9_,\-\*]+)(.*)",
    re.IGNORECASE,
)


def parse_suppression_comment(comment_text: str, line: int) -> SuppressionDirective | None:
    """Parse `# tfguard:ignore TFSEC-001,TFSEC-002 reason=... expires=YYYY-MM-DD`."""
    match = _SUPPRESSION_RE.search(comment_text)
    if not match:
        return None
    raw_ids = match.group(1)
    rest = match.group(2).strip()
    rule_ids = tuple(
        rid.strip().upper()
        for rid in raw_ids.split(",")
        if rid.strip()
    )
    if not rule_ids:
        return None

    expires = ""
    exp_match = re.search(r"expires\s*=\s*(\d{4}-\d{2}-\d{2})", rest, re.IGNORECASE)
    if exp_match:
        expires = exp_match.group(1)
        rest = (rest[:exp_match.start()] + " " + rest[exp_match.end():]).strip()

    reason = ""
    reason_match = re.search(r"reason\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|(.+))", rest, re.IGNORECASE)
    if reason_match:
        reason = (reason_match.group(1) or reason_match.group(2) or reason_match.group(3) or "").strip()

    return SuppressionDirective(
        rule_ids=rule_ids,
        line=line,
        reason=reason,
        expires=expires,
        raw=comment_text.strip(),
    )


# ---------------------------------------------------------------------------
# Zero-Dependency HCL2 Lexer
# ---------------------------------------------------------------------------

_DOUBLE_CHAR_OPS = {
    "==": "OP",
    "!=": "OP",
    "<=": "OP",
    ">=": "OP",
    "&&": "OP",
    "||": "OP",
    "=>": "ARROW",
}

_SINGLE_CHAR_TOKENS = {
    "{": "LBRACE",
    "}": "RBRACE",
    "[": "LBRACKET",
    "]": "RBRACKET",
    "(": "LPAREN",
    ")": "RPAREN",
    "=": "EQUALS",
    ",": "COMMA",
    ".": "DOT",
    ":": "COLON",
    "?": "QUESTION",
    "+": "OP",
    "-": "OP",
    "*": "OP",
    "/": "OP",
    "%": "OP",
    "!": "OP",
    "<": "OP",
    ">": "OP",
}


class HclLexer:
    """Zero-dependency lexical analyzer for Terraform HCL2 source text."""

    def __init__(self, text: str, file_path: str = "<memory>") -> None:
        self.text = text.replace("\r\n", "\n").replace("\r", "\n")
        self.file_path = file_path
        self.length = len(self.text)
        self.pos = 0
        self.line = 1
        self.col = 1
        self.suppressions: list[SuppressionDirective] = []

    def _peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        return self.text[idx] if 0 <= idx < self.length else ""

    def _advance(self, count: int = 1) -> str:
        out_chars: list[str] = []
        for _ in range(count):
            if self.pos >= self.length:
                break
            ch = self.text[self.pos]
            self.pos += 1
            if ch == "\n":
                self.line += 1
                self.col = 1
            else:
                self.col += 1
            out_chars.append(ch)
        return "".join(out_chars)

    def tokenize(self) -> tuple[list[Token], list[SuppressionDirective]]:
        tokens: list[Token] = []
        while self.pos < self.length:
            ch = self._peek()

            # Horizontal whitespace
            if ch in (" ", "\t"):
                self._advance()
                continue

            # Newline
            if ch == "\n":
                tok_line, tok_col = self.line, self.col
                self._advance()
                tokens.append(Token("NEWLINE", "\n", tok_line, tok_col, "\n"))
                continue

            # Line comments: # or //
            if ch == "#" or (ch == "/" and self._peek(1) == "/"):
                comment_line = self.line
                start = self.pos
                while self.pos < self.length and self._peek() != "\n":
                    self._advance()
                comment_text = self.text[start:self.pos]
                sup = parse_suppression_comment(comment_text, comment_line)
                if sup is not None:
                    self.suppressions.append(sup)
                continue

            # Block comments: /* ... */
            if ch == "/" and self._peek(1) == "*":
                start_line, start_col = self.line, self.col
                start = self.pos
                self._advance(2)
                closed = False
                while self.pos < self.length:
                    if self._peek() == "*" and self._peek(1) == "/":
                        self._advance(2)
                        closed = True
                        break
                    self._advance()
                if not closed:
                    raise HclSyntaxError("Unterminated block comment", self.file_path, start_line, start_col)
                comment_text = self.text[start:self.pos]
                sup = parse_suppression_comment(comment_text, start_line)
                if sup is not None:
                    self.suppressions.append(sup)
                continue

            # Heredoc: <<EOF or <<-EOF
            if ch == "<" and self._peek(1) == "<":
                tokens.append(self._read_heredoc())
                continue

            # Ellipsis: ...
            if ch == "." and self._peek(1) == "." and self._peek(2) == ".":
                tok_line, tok_col = self.line, self.col
                self._advance(3)
                tokens.append(Token("ELLIPSIS", "...", tok_line, tok_col, "..."))
                continue

            # Quoted string
            if ch == '"':
                tokens.append(self._read_string())
                continue

            # Number literal
            if ch.isdigit():
                tokens.append(self._read_number())
                continue

            # Identifier / keyword
            if ch.isalpha() or ch == "_":
                tokens.append(self._read_identifier())
                continue

            # Two-character operators
            two = ch + self._peek(1)
            if two in _DOUBLE_CHAR_OPS:
                tok_line, tok_col = self.line, self.col
                self._advance(2)
                tokens.append(Token(_DOUBLE_CHAR_OPS[two], two, tok_line, tok_col, two))
                continue

            # Single-character punctuation / operators
            if ch in _SINGLE_CHAR_TOKENS:
                tok_line, tok_col = self.line, self.col
                self._advance()
                tokens.append(Token(_SINGLE_CHAR_TOKENS[ch], ch, tok_line, tok_col, ch))
                continue

            raise HclSyntaxError(f"Unexpected character {ch!r}", self.file_path, self.line, self.col)

        tokens.append(Token("EOF", None, self.line, self.col, ""))
        return tokens, self.suppressions

    def _read_string(self) -> Token:
        start_line, start_col = self.line, self.col
        start_pos = self.pos
        self._advance()  # opening quote
        chars: list[str] = []
        interp_depth = 0

        while self.pos < self.length:
            ch = self._peek()
            if ch == "\n" and interp_depth == 0:
                raise HclSyntaxError("Unterminated string literal", self.file_path, start_line, start_col)

            # Track ${ ... } or %{ ... } template interpolation nesting
            if ch in ("$", "%") and self._peek(1) == "{":
                chars.append(self._advance(2))
                interp_depth += 1
                continue

            if interp_depth > 0:
                if ch == "{":
                    interp_depth += 1
                    chars.append(self._advance())
                    continue
                if ch == "}":
                    interp_depth -= 1
                    chars.append(self._advance())
                    continue
                if ch == '"':
                    # Quoted string inside interpolation
                    chars.append(self._advance())
                    while self.pos < self.length:
                        inner = self._peek()
                        if inner == "\\" and self.pos + 1 < self.length:
                            chars.append(self._advance(2))
                            continue
                        chars.append(self._advance())
                        if inner == '"':
                            break
                    continue
                chars.append(self._advance())
                continue

            if ch == "\\":
                self._advance()
                if self.pos >= self.length:
                    raise HclSyntaxError("Unterminated escape sequence", self.file_path, start_line, start_col)
                esc = self._advance()
                escape_map = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                chars.append(escape_map.get(esc, esc))
                continue

            if ch == '"':
                self._advance()
                raw = self.text[start_pos:self.pos]
                return Token("STRING", "".join(chars), start_line, start_col, raw)

            chars.append(self._advance())

        raise HclSyntaxError("Unterminated string literal", self.file_path, start_line, start_col)

    def _read_heredoc(self) -> Token:
        start_line, start_col = self.line, self.col
        start_pos = self.pos
        self._advance(2)  # <<
        strip_indent = False
        if self._peek() == "-":
            strip_indent = True
            self._advance()

        marker_chars: list[str] = []
        while self.pos < self.length and (self._peek().isalnum() or self._peek() in ("_", "-")):
            marker_chars.append(self._advance())
        marker = "".join(marker_chars)
        if not marker:
            raise HclSyntaxError("Missing heredoc delimiter marker", self.file_path, start_line, start_col)

        # Skip trailing spaces until newline
        while self.pos < self.length and self._peek() in (" ", "\t"):
            self._advance()
        if self._peek() != "\n":
            raise HclSyntaxError("Expected newline after heredoc marker", self.file_path, self.line, self.col)
        self._advance()

        body_lines: list[str] = []
        found_end = False
        while self.pos < self.length:
            line_start = self.pos
            while self.pos < self.length and self._peek() != "\n":
                self._advance()
            line_str = self.text[line_start:self.pos]
            if (strip_indent and line_str.strip() == marker) or (not strip_indent and line_str == marker):
                found_end = True
                break
            if self._peek() == "\n":
                self._advance()
            body_lines.append(line_str)

        if not found_end:
            raise HclSyntaxError(f"Unterminated heredoc <<{marker}", self.file_path, start_line, start_col)

        if strip_indent and body_lines:
            non_empty = [ln for ln in body_lines if ln.strip()]
            if non_empty:
                min_indent = min(len(ln) - len(ln.lstrip(" \t")) for ln in non_empty)
                body_lines = [ln[min_indent:] if len(ln) >= min_indent else "" for ln in body_lines]

        content = "\n".join(body_lines)
        raw = self.text[start_pos:self.pos]
        return Token("HEREDOC", content, start_line, start_col, raw)

    def _read_number(self) -> Token:
        start_line, start_col = self.line, self.col
        start_pos = self.pos
        is_float = False
        while self.pos < self.length and self._peek().isdigit():
            self._advance()
        if self._peek() == "." and self._peek(1).isdigit():
            is_float = True
            self._advance()
            while self.pos < self.length and self._peek().isdigit():
                self._advance()
        if self._peek() in ("e", "E"):
            is_float = True
            self._advance()
            if self._peek() in ("+", "-"):
                self._advance()
            while self.pos < self.length and self._peek().isdigit():
                self._advance()
        raw = self.text[start_pos:self.pos]
        val: int | float = float(raw) if is_float else int(raw)
        return Token("NUMBER", val, start_line, start_col, raw)

    def _read_identifier(self) -> Token:
        start_line, start_col = self.line, self.col
        start_pos = self.pos
        while self.pos < self.length and (self._peek().isalnum() or self._peek() in ("_", "-")):
            self._advance()
        raw = self.text[start_pos:self.pos]
        if raw == "true":
            return Token("BOOL", True, start_line, start_col, raw)
        if raw == "false":
            return Token("BOOL", False, start_line, start_col, raw)
        if raw == "null":
            return Token("NULL", None, start_line, start_col, raw)
        return Token("IDENT", raw, start_line, start_col, raw)


# ---------------------------------------------------------------------------
# Zero-Dependency HCL2 Recursive-Descent AST Parser
# ---------------------------------------------------------------------------


class HclParser:
    """Recursive-descent parser producing a typed HCL2 AST."""

    def __init__(
        self,
        tokens: list[Token],
        suppressions: list[SuppressionDirective],
        file_path: str = "<memory>",
    ) -> None:
        self.tokens = tokens
        self.suppressions = suppressions
        self.file_path = file_path
        self.idx = 0

    def _cur(self, offset: int = 0) -> Token:
        target = self.idx + offset
        if target >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[target]

    def _advance(self) -> Token:
        tok = self._cur()
        if self.idx < len(self.tokens) - 1:
            self.idx += 1
        return tok

    def _skip_newlines(self) -> None:
        while self._cur().kind == "NEWLINE":
            self._advance()

    def _expect(self, kind: str) -> Token:
        tok = self._cur()
        if tok.kind != kind:
            raise HclSyntaxError(
                f"Expected {kind}, got {tok.kind} ({tok.raw!r})",
                self.file_path,
                tok.line,
                tok.col,
            )
        return self._advance()

    def parse_document(self) -> HclDocument:
        doc = HclDocument(source_file=self.file_path, suppressions=list(self.suppressions))
        self._skip_newlines()
        while self._cur().kind != "EOF":
            self._parse_body_item(doc.attributes, doc.blocks)
            self._skip_newlines()
        return doc

    def _parse_body_item(
        self,
        attributes: dict[str, HclAttribute],
        blocks: list[HclBlock],
    ) -> None:
        tok = self._cur()
        if tok.kind not in ("IDENT", "STRING"):
            raise HclSyntaxError(
                f"Expected block type or attribute name, got {tok.kind} ({tok.raw!r})",
                self.file_path,
                tok.line,
                tok.col,
            )
        name_tok = self._advance()
        name = str(name_tok.value)

        # Attribute assignment: name = expr
        if self._cur().kind == "EQUALS":
            self._advance()
            value, raw_expr = self._parse_expression()
            attributes[name] = HclAttribute(
                name=name,
                value=value,
                line=name_tok.line,
                raw_expr=raw_expr,
            )
            return

        # Block header: type [label ...] { body }
        labels: list[str] = []
        while self._cur().kind in ("STRING", "IDENT"):
            lbl_tok = self._advance()
            labels.append(str(lbl_tok.value))

        self._expect("LBRACE")
        block = HclBlock(
            block_type=name,
            labels=labels,
            line=name_tok.line,
            source_file=self.file_path,
        )
        self._skip_newlines()
        while self._cur().kind not in ("RBRACE", "EOF"):
            self._parse_body_item(block.attributes, block.blocks)
            self._skip_newlines()
        end_tok = self._expect("RBRACE")
        block.end_line = end_tok.line
        blocks.append(block)

    def _parse_expression(self) -> tuple[Any, str]:
        """Parse an HCL2 expression. Returns `(python_value_or_HclExpression, raw_text)`."""
        start_idx = self.idx
        start_tok = self._cur()

        # Simple unary negative number literal (e.g. -1)
        if start_tok.kind == "OP" and start_tok.value == "-" and self._cur(1).kind == "NUMBER":
            self._advance()
            num_tok = self._advance()
            if self._is_expr_terminator(self._cur()):
                return -num_tok.value, f"-{num_tok.raw}"
            # Fall back to general expression capture
            self.idx = start_idx

        # Structured object map: { ... }
        if start_tok.kind == "LBRACE":
            val = self._parse_object()
            if self._is_expr_terminator(self._cur()):
                return val, self._slice_raw(start_idx, self.idx)
            # Trailing operators after object literal
            self._consume_rest_of_expr()
            raw = self._slice_raw(start_idx, self.idx)
            return HclExpression(raw=raw, line=start_tok.line), raw

        # Structured list/tuple: [ ... ] (unless it is a `for` comprehension)
        if start_tok.kind == "LBRACKET":
            if not self._looks_like_for_expr():
                val = self._parse_list()
                if self._is_expr_terminator(self._cur()):
                    return val, self._slice_raw(start_idx, self.idx)
                self._consume_rest_of_expr()
                raw = self._slice_raw(start_idx, self.idx)
                return HclExpression(raw=raw, line=start_tok.line), raw

        # Simple literal (string, heredoc, number, bool, null)
        if start_tok.kind in ("STRING", "HEREDOC", "NUMBER", "BOOL", "NULL"):
            tok = self._advance()
            if self._is_expr_terminator(self._cur()):
                return tok.value, tok.raw
            self._consume_rest_of_expr()
            raw = self._slice_raw(start_idx, self.idx)
            return HclExpression(raw=raw, line=start_tok.line), raw

        # Function call jsonencode(<value>) -> evaluate inner value directly for IAM/S3 policy inspection
        if (
            start_tok.kind == "IDENT"
            and start_tok.value == "jsonencode"
            and self._cur(1).kind == "LPAREN"
        ):
            self._advance()  # jsonencode
            self._advance()  # (
            self._skip_newlines()
            inner_val, _ = self._parse_expression()
            self._skip_newlines()
            if self._cur().kind == "RPAREN":
                self._advance()
                if self._is_expr_terminator(self._cur()):
                    return inner_val, self._slice_raw(start_idx, self.idx)
            self.idx = start_idx

        # General expression (references like var.foo, locals, function calls, ternaries)
        self._consume_rest_of_expr()
        raw = self._slice_raw(start_idx, self.idx)
        return HclExpression(raw=raw, line=start_tok.line), raw

    def _looks_like_for_expr(self) -> bool:
        scan = self.idx + 1
        while scan < len(self.tokens) and self.tokens[scan].kind == "NEWLINE":
            scan += 1
        return scan < len(self.tokens) and self.tokens[scan].kind == "IDENT" and self.tokens[scan].value == "for"

    def _parse_list(self) -> list[Any]:
        self._expect("LBRACKET")
        items: list[Any] = []
        self._skip_newlines()
        while self._cur().kind not in ("RBRACKET", "EOF"):
            val, _ = self._parse_expression()
            items.append(val)
            self._skip_newlines()
            if self._cur().kind == "COMMA":
                self._advance()
                self._skip_newlines()
            elif self._cur().kind != "RBRACKET":
                # Tolerate newline-separated list elements cleanly
                continue
        self._expect("RBRACKET")
        return items

    def _parse_object(self) -> dict[str, Any]:
        self._expect("LBRACE")
        obj: dict[str, Any] = {}
        self._skip_newlines()
        while self._cur().kind not in ("RBRACE", "EOF"):
            key_tok = self._cur()
            if key_tok.kind in ("STRING", "IDENT", "NUMBER", "BOOL"):
                self._advance()
                key = str(key_tok.value)
            elif key_tok.kind == "LPAREN":
                # Computed key expression: (var.key_name) = value
                key_start = self.idx
                self._consume_balanced("LPAREN", "RPAREN")
                key = self._slice_raw(key_start, self.idx)
            else:
                raise HclSyntaxError(
                    f"Expected object key, got {key_tok.kind} ({key_tok.raw!r})",
                    self.file_path,
                    key_tok.line,
                    key_tok.col,
                )

            if self._cur().kind in ("EQUALS", "COLON"):
                self._advance()
            else:
                raise HclSyntaxError(
                    f"Expected '=' or ':' after object key {key!r}",
                    self.file_path,
                    self._cur().line,
                    self._cur().col,
                )

            val, _ = self._parse_expression()
            obj[key] = val
            self._skip_newlines()
            if self._cur().kind == "COMMA":
                self._advance()
                self._skip_newlines()
        self._expect("RBRACE")
        return obj

    def _consume_balanced(self, open_kind: str, close_kind: str) -> None:
        self._expect(open_kind)
        depth = 1
        while self._cur().kind != "EOF" and depth > 0:
            k = self._cur().kind
            if k == open_kind:
                depth += 1
            elif k == close_kind:
                depth -= 1
            self._advance()

    def _is_expr_terminator(self, tok: Token) -> bool:
        if tok.kind in ("NEWLINE", "COMMA", "RBRACE", "RBRACKET", "RPAREN", "EOF"):
            return True
        # An expression after a complete primary value only continues on operators/accessors
        if tok.kind not in ("OP", "DOT", "LBRACKET", "QUESTION", "COLON", "ARROW", "LPAREN"):
            return True
        return False

    def _consume_rest_of_expr(self) -> None:
        paren_depth = 0
        bracket_depth = 0
        brace_depth = 0
        while self._cur().kind != "EOF":
            tok = self._cur()
            k = tok.kind
            if paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                if k in ("NEWLINE", "COMMA", "RBRACE", "RBRACKET", "RPAREN"):
                    break
            if k == "LPAREN":
                paren_depth += 1
            elif k == "RPAREN":
                if paren_depth == 0:
                    break
                paren_depth -= 1
            elif k == "LBRACKET":
                bracket_depth += 1
            elif k == "RBRACKET":
                if bracket_depth == 0:
                    break
                bracket_depth -= 1
            elif k == "LBRACE":
                brace_depth += 1
            elif k == "RBRACE":
                if brace_depth == 0:
                    break
                brace_depth -= 1
            self._advance()

    def _slice_raw(self, start_idx: int, end_idx: int) -> str:
        parts: list[str] = []
        for tok in self.tokens[start_idx:end_idx]:
            if tok.kind == "NEWLINE":
                parts.append(" ")
            elif tok.raw:
                parts.append(tok.raw)
        return "".join(parts).strip()


def parse_hcl_string(text: str, file_path: str = "<memory>") -> HclDocument:
    """Lex and parse HCL2 text into an `HclDocument`."""
    lexer = HclLexer(text, file_path=file_path)
    tokens, suppressions = lexer.tokenize()
    parser = HclParser(tokens, suppressions, file_path=file_path)
    return parser.parse_document()


def parse_hcl_file(path: Path) -> HclDocument:
    """Read and parse a `.tf` file from disk."""
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise HclSyntaxError(f"Unable to read file: {exc}", str(path), 1, 1) from exc
    return parse_hcl_string(content, file_path=str(path))


# ---------------------------------------------------------------------------
# Cross-File Variable & Locals Resolver
# ---------------------------------------------------------------------------


class ContextResolver:
    """Resolves simple `var.<name>` defaults and `local.<name>` expressions."""

    def __init__(self, documents: list[HclDocument]) -> None:
        self.variables: dict[str, Any] = {}
        self.locals: dict[str, Any] = {}
        for doc in documents:
            for block in doc.blocks:
                if block.block_type == "variable" and block.labels:
                    var_name = block.labels[0]
                    if "default" in block.attributes:
                        self.variables[var_name] = block.attributes["default"].value
                elif block.block_type == "locals":
                    for k, attr in block.attributes.items():
                        self.locals[k] = attr.value

    def resolve(self, value: Any, depth: int = 0) -> Any:
        if depth > 8:
            return value
        if isinstance(value, HclExpression):
            raw = value.raw.strip()
            if raw.startswith("var."):
                key = raw[4:]
                if key in self.variables:
                    return self.resolve(self.variables[key], depth + 1)
            elif raw.startswith("local."):
                key = raw[6:]
                if key in self.locals:
                    return self.resolve(self.locals[key], depth + 1)
            return value
        if isinstance(value, list):
            return [self.resolve(item, depth + 1) for item in value]
        if isinstance(value, dict):
            return {k: self.resolve(v, depth + 1) for k, v in value.items()}
        return value


# ---------------------------------------------------------------------------
# Policy Evaluation Helpers
# ---------------------------------------------------------------------------

_PUBLIC_S3_ACLS = {
    "public-read",
    "public-read-write",
    "authenticated-read",
    "website",
}

_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

_SENSITIVE_ATTR_RE = re.compile(
    r"(password|passwd|secret_key|access_key|secret_access_key|api_key|api_token|"
    r"auth_token|private_key|client_secret|master_password|db_password|admin_password|signing_key)$",
    re.IGNORECASE,
)

_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_GENERIC_TOKEN_PREFIX_RE = re.compile(r"\b(?:sk_live|rk_live|xoxb|xoxp)-[A-Za-z0-9\-]{12,}\b")


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int, float))]
    return []


def _port_range_includes(from_port: int | None, to_port: int | None, target_port: int) -> bool:
    if from_port is None or to_port is None:
        return False
    if from_port == 0 and to_port == 0:
        return True
    low, high = min(from_port, to_port), max(from_port, to_port)
    return low <= target_port <= high


def _is_all_ports(protocol: Any, from_port: int | None, to_port: int | None) -> bool:
    proto = str(protocol).strip().lower() if protocol is not None else ""
    if proto in ("-1", "all"):
        return True
    if from_port == 0 and to_port in (0, 65535):
        return True
    return False


def _extract_policy_statements(policy_value: Any) -> list[dict[str, Any]]:
    """Extract IAM/S3 policy statements from either a parsed dict or a JSON string."""
    doc: Any = policy_value
    if isinstance(policy_value, str):
        stripped = policy_value.strip()
        if stripped.startswith("{"):
            try:
                doc = json.loads(stripped)
            except json.JSONDecodeError:
                return []
    if isinstance(doc, dict):
        stmts = doc.get("Statement") or doc.get("statement")
        if isinstance(stmts, dict):
            return [stmts]
        if isinstance(stmts, list):
            return [s for s in stmts if isinstance(s, dict)]
    return []


def _bucket_ref_matches(attr_value: Any, bucket_name_label: str, bucket_literal: str | None) -> bool:
    """Check whether a companion resource `bucket = ...` targets a given `aws_s3_bucket`."""
    if isinstance(attr_value, HclExpression):
        raw = attr_value.raw
        if f"aws_s3_bucket.{bucket_name_label}." in raw or raw.strip() == f"aws_s3_bucket.{bucket_name_label}":
            return True
    if isinstance(attr_value, str):
        if f"aws_s3_bucket.{bucket_name_label}." in attr_value:
            return True
        if bucket_literal and attr_value == bucket_literal:
            return True
    return False


# ---------------------------------------------------------------------------
# Terraform IaC Security Auditor Engine
# ---------------------------------------------------------------------------


class TerraformSecurityAuditor:
    """Offline static security auditor implementing 22 Terraform IaC rules."""

    def __init__(
        self,
        fail_on: Severity = Severity.HIGH,
        strict_suppressions: bool = False,
        reference_date: date | None = None,
    ) -> None:
        self.fail_on = fail_on
        self.strict_suppressions = strict_suppressions
        self.reference_date = reference_date or date.today()

    def audit_path(self, target_path: str | Path) -> AuditReport:
        """Scan a single `.tf` file or recursively scan a directory of `.tf` files."""
        path = Path(target_path)
        if not path.exists():
            raise HclSyntaxError(f"Path does not exist: {path}", str(path), 1, 1)

        if path.is_file():
            tf_files = [path]
        else:
            tf_files = sorted(
                p for p in path.rglob("*.tf")
                if ".terraform" not in p.parts
            )

        documents = [parse_hcl_file(tf_file) for tf_file in tf_files]
        return self.audit_documents(documents, target=str(path))

    def audit_hcl_text(self, text: str, file_path: str = "main.tf") -> AuditReport:
        """Audit an in-memory HCL2 configuration string."""
        doc = parse_hcl_string(text, file_path=file_path)
        return self.audit_documents([doc], target=file_path)

    def audit_documents(self, documents: list[HclDocument], target: str = "<memory>") -> AuditReport:
        resolver = ContextResolver(documents)
        all_blocks: list[tuple[HclDocument, HclBlock]] = []
        for doc in documents:
            for block in doc.blocks:
                all_blocks.append((doc, block))

        # Index companion S3 resources for cross-resource checks (TFSEC-002/003/004)
        s3_pab_blocks = [
            b for _, b in all_blocks
            if b.block_type == "resource" and len(b.labels) >= 2 and b.labels[0] == "aws_s3_bucket_public_access_block"
        ]
        s3_enc_blocks = [
            b for _, b in all_blocks
            if b.block_type == "resource" and len(b.labels) >= 2 and b.labels[0] == "aws_s3_bucket_server_side_encryption_configuration"
        ]
        s3_ver_blocks = [
            b for _, b in all_blocks
            if b.block_type == "resource" and len(b.labels) >= 2 and b.labels[0] == "aws_s3_bucket_versioning"
        ]

        raw_findings: list[tuple[HclDocument, HclBlock, AuditFinding]] = []
        resource_count = 0

        for doc, block in all_blocks:
            btype = block.block_type
            res_type = block.labels[0] if block.labels else ""
            res_name = block.labels[1] if len(block.labels) >= 2 else ""

            if btype in ("resource", "data", "module"):
                resource_count += 1

            # Universal secret scan across every block (TFSEC-011)
            self._check_hardcoded_secrets(doc, block, resolver, raw_findings)

            # Terraform core & supply chain blocks (TFSEC-015, TFSEC-016, TFSEC-017)
            if btype == "terraform":
                self._check_terraform_block(doc, block, resolver, raw_findings)

            # Module pinning & transport (TFSEC-020)
            if btype == "module":
                self._check_module_block(doc, block, resolver, raw_findings)

            # Data sources (aws_iam_policy_document -> TFSEC-010)
            if btype == "data" and res_type == "aws_iam_policy_document":
                self._check_iam_policy_document(doc, block, resolver, raw_findings)

            if btype != "resource" or not res_type:
                continue

            # AWS S3 checks (TFSEC-001..004, TFSEC-021)
            if res_type == "aws_s3_bucket":
                self._check_s3_bucket(
                    doc, block, res_name, resolver,
                    s3_pab_blocks, s3_enc_blocks, s3_ver_blocks,
                    raw_findings,
                )
            elif res_type == "aws_s3_bucket_acl":
                self._check_s3_acl(doc, block, resolver, raw_findings)
            elif res_type == "aws_s3_bucket_public_access_block":
                self._check_s3_pab_resource(doc, block, resolver, raw_findings)
            elif res_type == "aws_s3_bucket_policy":
                self._check_s3_bucket_policy(doc, block, resolver, raw_findings)

            # AWS Security Groups (TFSEC-005, TFSEC-006, TFSEC-022)
            elif res_type == "aws_security_group":
                self._check_security_group(doc, block, resolver, raw_findings)
            elif res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
                self._check_security_group_rule(doc, block, res_type, resolver, raw_findings)

            # AWS RDS (TFSEC-007, TFSEC-008)
            elif res_type in ("aws_db_instance", "aws_rds_cluster"):
                self._check_rds(doc, block, res_type, resolver, raw_findings)

            # AWS EBS & EC2 (TFSEC-009, TFSEC-014)
            elif res_type == "aws_ebs_volume":
                self._check_ebs_volume(doc, block, resolver, raw_findings)
            elif res_type in ("aws_instance", "aws_launch_template"):
                self._check_ec2_compute(doc, block, res_type, resolver, raw_findings)

            # AWS IAM Policies (TFSEC-010)
            elif res_type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
                self._check_iam_policy(doc, block, resolver, raw_findings)

            # AWS CloudTrail (TFSEC-012)
            elif res_type == "aws_cloudtrail":
                self._check_cloudtrail(doc, block, resolver, raw_findings)

            # AWS KMS (TFSEC-013)
            elif res_type == "aws_kms_key":
                self._check_kms_key(doc, block, resolver, raw_findings)

            # Azure Storage (TFSEC-018)
            elif res_type == "azurerm_storage_account":
                self._check_azure_storage(doc, block, resolver, raw_findings)

            # GCP Compute Firewall (TFSEC-019)
            elif res_type == "google_compute_firewall":
                self._check_gcp_firewall(doc, block, resolver, raw_findings)

        # Apply suppression directives & sort deterministically
        active: list[AuditFinding] = []
        suppressed: list[AuditFinding] = []
        for doc, block, finding in raw_findings:
            sup = self._find_matching_suppression(doc, block, finding)
            if sup is not None:
                finding.suppressed = True
                finding.suppression_reason = sup.reason
                finding.suppression_line = sup.line
                suppressed.append(finding)
            else:
                active.append(finding)

        sort_key = lambda f: (-SEVERITY_RANK[f.severity], f.file_path, f.line, f.rule_id, f.resource)
        active.sort(key=sort_key)
        suppressed.sort(key=sort_key)

        counts = {sev.value: 0 for sev in Severity}
        penalty = 0
        for f in active:
            counts[f.severity.value] += 1
            penalty += SEVERITY_WEIGHT[f.severity]

        score = max(0, 100 - penalty)
        grade = self._compute_grade(score, counts)
        fail_rank = SEVERITY_RANK[self.fail_on]
        passed = not any(SEVERITY_RANK[f.severity] >= fail_rank for f in active)

        return AuditReport(
            target=target,
            files_scanned=[d.source_file for d in documents],
            resources_scanned=resource_count,
            findings=active,
            suppressed_findings=suppressed,
            score=score,
            grade=grade,
            severity_counts=counts,
            passed=passed,
            fail_on=self.fail_on,
        )

    def _emit(
        self,
        bucket: list[tuple[HclDocument, HclBlock, AuditFinding]],
        doc: HclDocument,
        block: HclBlock,
        rule_id: str,
        message: str,
        line: int | None = None,
    ) -> None:
        rule = RULE_CATALOG[rule_id]
        bucket.append(
            (
                doc,
                block,
                AuditFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    category=rule.category,
                    resource=block.address,
                    file_path=doc.source_file,
                    line=line if line is not None else block.line,
                    message=message,
                    remediation=rule.remediation,
                ),
            )
        )

    def _find_matching_suppression(
        self,
        doc: HclDocument,
        block: HclBlock,
        finding: AuditFinding,
    ) -> SuppressionDirective | None:
        candidate_lines = {
            finding.line,
            finding.line - 1,
            block.line,
            block.line - 1,
        }
        for sup in doc.suppressions:
            if not sup.matches(finding.rule_id):
                continue
            if sup.line not in candidate_lines and not (block.line <= sup.line <= block.end_line and sup.line in (finding.line, finding.line - 1)):
                continue
            if sup.is_expired(self.reference_date):
                continue
            if self.strict_suppressions and not sup.reason:
                continue
            return sup
        return None

    @staticmethod
    def _compute_grade(score: int, counts: dict[str, int]) -> str:
        if counts.get("CRITICAL", 0) > 0:
            return "F"
        total = sum(counts.values())
        if score >= 98 and total == 0:
            return "A+"
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"

    # ---- Individual Rule Implementations ----

    def _check_s3_acl(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        acl_val = resolver.resolve(block.get_attr("acl"))
        if isinstance(acl_val, str) and acl_val.strip().lower() in _PUBLIC_S3_ACLS:
            self._emit(
                out, doc, block, "TFSEC-001",
                f"S3 bucket ACL is set to public value `{acl_val}`.",
                line=block.get_attr_line("acl"),
            )

    def _check_s3_bucket(
        self,
        doc: HclDocument,
        block: HclBlock,
        res_name: str,
        resolver: ContextResolver,
        s3_pab_blocks: list[HclBlock],
        s3_enc_blocks: list[HclBlock],
        s3_ver_blocks: list[HclBlock],
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        # TFSEC-001: inline acl attribute
        self._check_s3_acl(doc, block, resolver, out)

        bucket_lit = resolver.resolve(block.get_attr("bucket"))
        bucket_str = bucket_lit if isinstance(bucket_lit, str) else None

        # TFSEC-002: companion public access block present & complete
        matched_pab = [
            pab for pab in s3_pab_blocks
            if _bucket_ref_matches(pab.get_attr("bucket"), res_name, bucket_str)
        ]
        if not matched_pab:
            self._emit(
                out, doc, block, "TFSEC-002",
                f"S3 bucket `{block.address}` has no companion `aws_s3_bucket_public_access_block` resource.",
            )

        # TFSEC-003: server-side encryption (inline or companion)
        has_inline_enc = bool(block.child_blocks("server_side_encryption_configuration"))
        has_comp_enc = any(
            _bucket_ref_matches(enc.get_attr("bucket"), res_name, bucket_str)
            for enc in s3_enc_blocks
        )
        if not (has_inline_enc or has_comp_enc):
            self._emit(
                out, doc, block, "TFSEC-003",
                f"S3 bucket `{block.address}` does not configure server-side encryption.",
            )

        # TFSEC-004: versioning enabled (inline or companion)
        inline_ver_enabled = False
        for vb in block.child_blocks("versioning"):
            if _as_bool(resolver.resolve(vb.get_attr("enabled"))) is True:
                inline_ver_enabled = True
        comp_ver_enabled = False
        for vb in s3_ver_blocks:
            if not _bucket_ref_matches(vb.get_attr("bucket"), res_name, bucket_str):
                continue
            for cfg in vb.child_blocks("versioning_configuration"):
                status = resolver.resolve(cfg.get_attr("status"))
                if isinstance(status, str) and status.strip().lower() == "enabled":
                    comp_ver_enabled = True
        if not (inline_ver_enabled or comp_ver_enabled):
            self._emit(
                out, doc, block, "TFSEC-004",
                f"S3 bucket `{block.address}` does not have object versioning enabled.",
            )

    def _check_s3_pab_resource(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        required_flags = (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        )
        missing_or_false = [
            flag for flag in required_flags
            if _as_bool(resolver.resolve(block.get_attr(flag))) is not True
        ]
        if missing_or_false:
            self._emit(
                out, doc, block, "TFSEC-002",
                f"Public access block `{block.address}` leaves protections disabled: {', '.join(missing_or_false)}.",
            )

    def _check_s3_bucket_policy(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        policy_val = resolver.resolve(block.get_attr("policy"))
        for stmt in _extract_policy_statements(policy_val):
            effect = str(stmt.get("Effect", "")).strip().lower()
            if effect != "allow":
                continue
            principal = stmt.get("Principal")
            is_wildcard_principal = False
            if principal == "*":
                is_wildcard_principal = True
            elif isinstance(principal, dict):
                aws_p = principal.get("AWS")
                if aws_p == "*" or (isinstance(aws_p, list) and "*" in aws_p):
                    is_wildcard_principal = True
            has_condition = bool(stmt.get("Condition"))
            if is_wildcard_principal and not has_condition:
                self._emit(
                    out, doc, block, "TFSEC-021",
                    f"S3 bucket policy `{block.address}` grants `Allow` to wildcard Principal `*` without any Condition.",
                    line=block.get_attr_line("policy"),
                )
                break

    def _check_security_group(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        for ing in block.child_blocks("ingress"):
            cidrs = _as_str_list(resolver.resolve(ing.get_attr("cidr_blocks"))) + _as_str_list(
                resolver.resolve(ing.get_attr("ipv6_cidr_blocks"))
            )
            if not any(c in _OPEN_CIDRS for c in cidrs):
                continue
            proto = resolver.resolve(ing.get_attr("protocol"))
            from_p = _as_int(resolver.resolve(ing.get_attr("from_port")))
            to_p = _as_int(resolver.resolve(ing.get_attr("to_port")))

            if _is_all_ports(proto, from_p, to_p):
                self._emit(
                    out, doc, block, "TFSEC-006",
                    f"Security group `{block.address}` allows unrestricted all-ports ingress from internet CIDR.",
                    line=ing.line,
                )
            else:
                if _port_range_includes(from_p, to_p, 22):
                    self._emit(
                        out, doc, block, "TFSEC-005",
                        f"Security group `{block.address}` exposes SSH (port 22) to `0.0.0.0/0` or `::/0`.",
                        line=ing.line,
                    )
                if _port_range_includes(from_p, to_p, 3389):
                    self._emit(
                        out, doc, block, "TFSEC-005",
                        f"Security group `{block.address}` exposes RDP (port 3389) to `0.0.0.0/0` or `::/0`.",
                        line=ing.line,
                    )

        for egr in block.child_blocks("egress"):
            cidrs = _as_str_list(resolver.resolve(egr.get_attr("cidr_blocks"))) + _as_str_list(
                resolver.resolve(egr.get_attr("ipv6_cidr_blocks"))
            )
            proto = resolver.resolve(egr.get_attr("protocol"))
            from_p = _as_int(resolver.resolve(egr.get_attr("from_port")))
            to_p = _as_int(resolver.resolve(egr.get_attr("to_port")))
            if any(c in _OPEN_CIDRS for c in cidrs) and _is_all_ports(proto, from_p, to_p):
                self._emit(
                    out, doc, block, "TFSEC-022",
                    f"Security group `{block.address}` allows unrestricted all-protocol egress to the public internet.",
                    line=egr.line,
                )

    def _check_security_group_rule(
        self,
        doc: HclDocument,
        block: HclBlock,
        res_type: str,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        if res_type == "aws_security_group_rule":
            rule_type = str(resolver.resolve(block.get_attr("type")) or "").strip().lower()
            if rule_type != "ingress":
                return
            cidrs = _as_str_list(resolver.resolve(block.get_attr("cidr_blocks"))) + _as_str_list(
                resolver.resolve(block.get_attr("ipv6_cidr_blocks"))
            )
            proto = resolver.resolve(block.get_attr("protocol"))
        else:
            cidrs = _as_str_list(resolver.resolve(block.get_attr("cidr_ipv4"))) + _as_str_list(
                resolver.resolve(block.get_attr("cidr_ipv6"))
            )
            proto = resolver.resolve(block.get_attr("ip_protocol"))

        if not any(c in _OPEN_CIDRS for c in cidrs):
            return
        from_p = _as_int(resolver.resolve(block.get_attr("from_port")))
        to_p = _as_int(resolver.resolve(block.get_attr("to_port")))

        if _is_all_ports(proto, from_p, to_p):
            self._emit(
                out, doc, block, "TFSEC-006",
                f"Security group rule `{block.address}` permits all-ports ingress from the internet.",
            )
        else:
            if _port_range_includes(from_p, to_p, 22):
                self._emit(
                    out, doc, block, "TFSEC-005",
                    f"Security group rule `{block.address}` exposes SSH (port 22) to the public internet.",
                )
            if _port_range_includes(from_p, to_p, 3389):
                self._emit(
                    out, doc, block, "TFSEC-005",
                    f"Security group rule `{block.address}` exposes RDP (port 3389) to the public internet.",
                )

    def _check_rds(
        self,
        doc: HclDocument,
        block: HclBlock,
        res_type: str,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        enc = _as_bool(resolver.resolve(block.get_attr("storage_encrypted")))
        if enc is not True:
            self._emit(
                out, doc, block, "TFSEC-007",
                f"RDS resource `{block.address}` does not enable `storage_encrypted = true`.",
                line=block.get_attr_line("storage_encrypted"),
            )
        if res_type == "aws_db_instance":
            pub = _as_bool(resolver.resolve(block.get_attr("publicly_accessible")))
            if pub is True:
                self._emit(
                    out, doc, block, "TFSEC-008",
                    f"RDS instance `{block.address}` is configured with `publicly_accessible = true`.",
                    line=block.get_attr_line("publicly_accessible"),
                )

    def _check_ebs_volume(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        if _as_bool(resolver.resolve(block.get_attr("encrypted"))) is not True:
            self._emit(
                out, doc, block, "TFSEC-009",
                f"EBS volume `{block.address}` does not set `encrypted = true`.",
                line=block.get_attr_line("encrypted"),
            )

    def _check_ec2_compute(
        self,
        doc: HclDocument,
        block: HclBlock,
        res_type: str,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        # TFSEC-009: block devices encrypted
        for dev_type in ("root_block_device", "ebs_block_device"):
            for dev in block.child_blocks(dev_type):
                if _as_bool(resolver.resolve(dev.get_attr("encrypted"))) is not True:
                    self._emit(
                        out, doc, block, "TFSEC-009",
                        f"EC2 `{block.address}` {dev_type} does not set `encrypted = true`.",
                        line=dev.line,
                    )

        # TFSEC-014: IMDSv2 required
        meta_blocks = block.child_blocks("metadata_options")
        imdsv2_ok = False
        for mb in meta_blocks:
            tokens = resolver.resolve(mb.get_attr("http_tokens"))
            if isinstance(tokens, str) and tokens.strip().lower() == "required":
                imdsv2_ok = True
        if not imdsv2_ok:
            self._emit(
                out, doc, block, "TFSEC-014",
                f"Compute resource `{block.address}` ({res_type}) does not enforce IMDSv2 (`http_tokens = \"required\"`).",
                line=meta_blocks[0].line if meta_blocks else block.line,
            )

    def _check_iam_policy(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        policy_val = resolver.resolve(block.get_attr("policy"))
        for stmt in _extract_policy_statements(policy_val):
            effect = str(stmt.get("Effect", "")).strip().lower()
            if effect != "allow":
                continue
            actions = _as_str_list(stmt.get("Action"))
            resources = _as_str_list(stmt.get("Resource"))
            wild_action = any(a in ("*", "*:*") for a in actions)
            wild_res = any(r == "*" for r in resources)
            if wild_action and wild_res:
                self._emit(
                    out, doc, block, "TFSEC-010",
                    f"IAM policy `{block.address}` grants Allow on wildcard Action (`*`) and Resource (`*`).",
                    line=block.get_attr_line("policy"),
                )
                break

    def _check_iam_policy_document(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        for stmt in block.child_blocks("statement"):
            effect = str(resolver.resolve(stmt.get_attr("effect")) or "Allow").strip().lower()
            if effect != "allow":
                continue
            actions = _as_str_list(resolver.resolve(stmt.get_attr("actions")))
            resources = _as_str_list(resolver.resolve(stmt.get_attr("resources")))
            if any(a in ("*", "*:*") for a in actions) and any(r == "*" for r in resources):
                self._emit(
                    out, doc, block, "TFSEC-010",
                    f"IAM policy document `{block.address}` statement grants wildcard actions on `*`.",
                    line=stmt.line,
                )
                break

    def _check_hardcoded_secrets(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        def inspect_attrs(curr_block: HclBlock) -> None:
            for attr_name, attr in curr_block.attributes.items():
                val = attr.value
                # Only flag literal strings (not var.xxx / data.xxx expressions)
                if isinstance(val, str):
                    self._inspect_string_secret(doc, block, attr_name, val, attr.line, out)
                elif isinstance(val, dict):
                    for k, v in val.items():
                        if isinstance(v, str):
                            self._inspect_string_secret(doc, block, str(k), v, attr.line, out)
                elif isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            self._inspect_string_secret(doc, block, attr_name, item, attr.line, out)
            for child in curr_block.blocks:
                inspect_attrs(child)

        # Skip variable `description` or `type` metadata while still checking `default`
        if block.block_type == "variable":
            if "default" in block.attributes and isinstance(block.attributes["default"].value, str):
                var_name = block.labels[0] if block.labels else "default"
                self._inspect_string_secret(
                    doc, block, var_name, block.attributes["default"].value,
                    block.attributes["default"].line, out,
                )
            return

        inspect_attrs(block)

    def _inspect_string_secret(
        self,
        doc: HclDocument,
        block: HclBlock,
        attr_name: str,
        val: str,
        line: int,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        stripped = val.strip()
        if not stripped:
            return
        # Ignore template interpolations that only wrap a variable or data reference
        if stripped.startswith("${") and stripped.endswith("}"):
            return

        if _AWS_ACCESS_KEY_RE.search(stripped):
            self._emit(
                out, doc, block, "TFSEC-011",
                f"Detected hardcoded AWS access key literal in `{attr_name}`.",
                line=line,
            )
            return
        if _PRIVATE_KEY_HEADER_RE.search(stripped):
            self._emit(
                out, doc, block, "TFSEC-011",
                f"Detected embedded private key material in `{attr_name}`.",
                line=line,
            )
            return
        if _GITHUB_TOKEN_RE.search(stripped) or _GENERIC_TOKEN_PREFIX_RE.search(stripped):
            self._emit(
                out, doc, block, "TFSEC-011",
                f"Detected hardcoded API token literal in `{attr_name}`.",
                line=line,
            )
            return
        if _SENSITIVE_ATTR_RE.search(attr_name) and len(stripped) >= 6:
            # Allow explicit placeholders like `changeme`? No, even weak literal passwords in IaC should be flagged!
            # Only skip obvious ARN/path references to secret managers
            if stripped.startswith(("arn:aws:secretsmanager:", "arn:aws:ssm:", "projects/", "/subscriptions/")):
                return
            self._emit(
                out, doc, block, "TFSEC-011",
                f"Sensitive attribute `{attr_name}` contains a hardcoded literal string instead of a secret reference.",
                line=line,
            )

    def _check_cloudtrail(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        log_val = _as_bool(resolver.resolve(block.get_attr("enable_log_file_validation")))
        multi_reg = _as_bool(resolver.resolve(block.get_attr("is_multi_region_trail")))
        issues: list[str] = []
        if log_val is not True:
            issues.append("enable_log_file_validation != true")
        if multi_reg is not True:
            issues.append("is_multi_region_trail != true")
        if issues:
            self._emit(
                out, doc, block, "TFSEC-012",
                f"CloudTrail `{block.address}` has weakened audit integrity: {'; '.join(issues)}.",
            )

    def _check_kms_key(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        key_spec = str(resolver.resolve(block.get_attr("customer_master_key_spec")) or "SYMMETRIC_DEFAULT")
        if key_spec.upper() != "SYMMETRIC_DEFAULT":
            return  # AWS KMS automatic rotation applies to symmetric keys
        if _as_bool(resolver.resolve(block.get_attr("enable_key_rotation"))) is not True:
            self._emit(
                out, doc, block, "TFSEC-013",
                f"Symmetric KMS key `{block.address}` does not set `enable_key_rotation = true`.",
                line=block.get_attr_line("enable_key_rotation"),
            )

    def _check_terraform_block(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        # TFSEC-015: required_version
        req_ver = resolver.resolve(block.get_attr("required_version"))
        if not isinstance(req_ver, str) or not req_ver.strip() or req_ver.strip() == "*":
            self._emit(
                out, doc, block, "TFSEC-015",
                "Terraform block omits a pinned `required_version` constraint.",
                line=block.get_attr_line("required_version"),
            )

        # TFSEC-016: required_providers version constraints
        for rp in block.child_blocks("required_providers"):
            for prov_name, prov_attr in rp.attributes.items():
                val = resolver.resolve(prov_attr.value)
                if isinstance(val, dict):
                    ver = val.get("version")
                    if not isinstance(ver, str) or not ver.strip() or ver.strip() == "*":
                        self._emit(
                            out, doc, block, "TFSEC-016",
                            f"Provider `{prov_name}` in `required_providers` lacks a pinned `version` constraint.",
                            line=prov_attr.line,
                        )
                elif not isinstance(val, str) or not val.strip() or val.strip() == "*":
                    self._emit(
                        out, doc, block, "TFSEC-016",
                        f"Provider `{prov_name}` in `required_providers` has an unpinned version.",
                        line=prov_attr.line,
                    )

        # TFSEC-017: remote backend encryption
        for backend in block.child_blocks("backend"):
            backend_type = backend.labels[0].lower() if backend.labels else ""
            if backend_type == "s3":
                if _as_bool(resolver.resolve(backend.get_attr("encrypt"))) is not True:
                    self._emit(
                        out, doc, block, "TFSEC-017",
                        "Terraform S3 remote backend does not set `encrypt = true`.",
                        line=backend.line,
                    )
            elif backend_type == "http":
                addr = str(resolver.resolve(backend.get_attr("address")) or "")
                if addr.lower().startswith("http://"):
                    self._emit(
                        out, doc, block, "TFSEC-017",
                        f"Terraform HTTP backend uses unencrypted transport `{addr}`.",
                        line=backend.get_attr_line("address"),
                    )

    def _check_azure_storage(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        https_new = _as_bool(resolver.resolve(block.get_attr("https_traffic_only_enabled")))
        https_old = _as_bool(resolver.resolve(block.get_attr("enable_https_traffic_only")))
        if https_new is False or https_old is False:
            self._emit(
                out, doc, block, "TFSEC-018",
                f"Azure Storage Account `{block.address}` explicitly disables HTTPS-only traffic.",
                line=block.line,
            )
        min_tls = resolver.resolve(block.get_attr("min_tls_version"))
        if isinstance(min_tls, str) and min_tls.strip().upper() in ("TLS1_0", "TLS1_1"):
            self._emit(
                out, doc, block, "TFSEC-018",
                f"Azure Storage Account `{block.address}` permits weak TLS version `{min_tls}`.",
                line=block.get_attr_line("min_tls_version"),
            )

    def _check_gcp_firewall(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        direction = str(resolver.resolve(block.get_attr("direction")) or "INGRESS").strip().upper()
        if direction != "INGRESS":
            return
        sources = _as_str_list(resolver.resolve(block.get_attr("source_ranges")))
        if not any(s in _OPEN_CIDRS for s in sources):
            return
        for allow in block.child_blocks("allow"):
            proto = str(resolver.resolve(allow.get_attr("protocol")) or "").strip().lower()
            ports = _as_str_list(resolver.resolve(allow.get_attr("ports")))
            if proto == "all" or not ports:
                self._emit(
                    out, doc, block, "TFSEC-019",
                    f"GCP firewall `{block.address}` allows unrestricted `{proto or 'all'}` traffic from `0.0.0.0/0`.",
                    line=allow.line,
                )
                continue
            for p_spec in ports:
                if "-" in p_spec:
                    parts = p_spec.split("-", 1)
                    lo, hi = _as_int(parts[0]), _as_int(parts[1])
                    if _port_range_includes(lo, hi, 22) or _port_range_includes(lo, hi, 3389):
                        self._emit(
                            out, doc, block, "TFSEC-019",
                            f"GCP firewall `{block.address}` exposes port range `{p_spec}` (SSH/RDP) to the internet.",
                            line=allow.line,
                        )
                        break
                else:
                    p_num = _as_int(p_spec)
                    if p_num in (22, 3389):
                        self._emit(
                            out, doc, block, "TFSEC-019",
                            f"GCP firewall `{block.address}` exposes administrative port `{p_num}` to the internet.",
                            line=allow.line,
                        )
                        break

    def _check_module_block(
        self,
        doc: HclDocument,
        block: HclBlock,
        resolver: ContextResolver,
        out: list[tuple[HclDocument, HclBlock, AuditFinding]],
    ) -> None:
        source = resolver.resolve(block.get_attr("source"))
        if not isinstance(source, str) or not source.strip():
            return
        src = source.strip()

        # Local relative paths are versioned with the repository itself
        if src.startswith(("./", "../", "/")):
            return

        if src.lower().startswith("http://"):
            self._emit(
                out, doc, block, "TFSEC-020",
                f"Module `{block.address}` fetches source over plaintext HTTP (`{src}`).",
                line=block.get_attr_line("source"),
            )
            return

        if src.startswith(("git::", "github.com/", "gitlab.com/", "bitbucket.org/", "https://")):
            if "?ref=" not in src and "&ref=" not in src:
                self._emit(
                    out, doc, block, "TFSEC-020",
                    f"Remote Git/HTTPS module `{block.address}` is not pinned with a `?ref=` commit or tag.",
                    line=block.get_attr_line("source"),
                )
            return

        # Terraform Registry module (namespace/name/provider)
        ver = resolver.resolve(block.get_attr("version"))
        if not isinstance(ver, str) or not ver.strip() or ver.strip() == "*":
            self._emit(
                out, doc, block, "TFSEC-020",
                f"Registry module `{block.address}` (`{src}`) omits a pinned `version` constraint.",
                line=block.get_attr_line("source"),
            )


# ---------------------------------------------------------------------------
# Report Formatters (JSON, Markdown, SARIF 2.1.0)
# ---------------------------------------------------------------------------


def format_json_report(report: AuditReport) -> str:
    """Serialize an `AuditReport` into deterministic indented JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def format_markdown_report(report: AuditReport) -> str:
    """Render a pull-request-ready Markdown audit summary."""
    status_badge = "PASS" if report.passed else "FAIL"
    lines = [
        f"# Terraform IaC Static Security Audit — {status_badge}",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Files Scanned:** `{len(report.files_scanned)}` | **Blocks Inspected:** `{report.resources_scanned}`",
        f"- **Security Score:** `{report.score}/100` (**Grade {report.grade}**)",
        f"- **Gate Threshold:** `{report.fail_on.value}` | **Active Findings:** `{len(report.findings)}` | **Suppressed:** `{len(report.suppressed_findings)}`",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Active Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {report.severity_counts['CRITICAL']} |",
        f"| HIGH | {report.severity_counts['HIGH']} |",
        f"| MEDIUM | {report.severity_counts['MEDIUM']} |",
        f"| LOW | {report.severity_counts['LOW']} |",
        "",
    ]

    if report.findings:
        lines.extend([
            "## Active Security Findings",
            "",
            "| Rule | Severity | Location | Resource | Summary |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in report.findings:
            loc = f"`{f.file_path}:{f.line}`"
            lines.append(f"| `{f.rule_id}` | **{f.severity.value}** | {loc} | `{f.resource}` | {f.message} |")
        lines.append("")
    else:
        lines.append("No active security findings detected.")
        lines.append("")

    if report.suppressed_findings:
        lines.extend([
            "## Suppressed Findings Audit Trail",
            "",
            "| Rule | Location | Resource | Reason |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in report.suppressed_findings:
            reason = s.suppression_reason or "(no reason provided)"
            lines.append(f"| `{s.rule_id}` | `{s.file_path}:{s.line}` | `{s.resource}` | {reason} |")
        lines.append("")

    return "\n".join(lines)


def format_sarif_report(report: AuditReport) -> str:
    """Emit a standards-compliant SARIF 2.1.0 JSON document."""
    rules_payload = []
    for rule_id in sorted(RULE_CATALOG):
        r = RULE_CATALOG[rule_id]
        rules_payload.append({
            "id": r.rule_id,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {
                "text": r.remediation,
                "markdown": f"**Category:** {r.category} ({r.cloud_provider})\n\n**Remediation:** {r.remediation}",
            },
            "defaultConfiguration": {"level": SEVERITY_SARIF_LEVEL[r.severity]},
            "properties": {
                "tags": ["security", "terraform", "iac", r.cloud_provider.lower()],
                "security-severity": SEVERITY_CVSS_HINT[r.severity],
            },
        })

    results_payload = []
    for finding in report.findings + report.suppressed_findings:
        uri = finding.file_path.lstrip("/")
        res_entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": SEVERITY_SARIF_LEVEL[finding.severity],
            "message": {"text": f"[{finding.resource}] {finding.message} Remediation: {finding.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(1, finding.line)},
                    }
                }
            ],
            "properties": {
                "severity": finding.severity.value,
                "resource": finding.resource,
                "category": finding.category,
            },
        }
        if finding.suppressed:
            res_entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": finding.suppression_reason or "Inline tfguard:ignore directive",
                }
            ]
        results_payload.append(res_entry)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="terraform_hcl_auditor",
        description="Zero-dependency Terraform HCL2 static security auditor (22 rules, SARIF 2.1.0).",
    )
    parser.add_argument("target", help="Path to a .tf file or directory containing Terraform files.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Minimum severity that triggers exit code 1 (default: HIGH).",
    )
    parser.add_argument(
        "--strict-suppressions",
        action="store_true",
        help="Require explicit `reason=...` in every `# tfguard:ignore` comment.",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional output file path. Prints to stdout when omitted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    auditor = TerraformSecurityAuditor(
        fail_on=Severity[args.fail_on],
        strict_suppressions=args.strict_suppressions,
    )
    try:
        report = auditor.audit_path(args.target)
    except HclSyntaxError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = format_json_report(report)
    elif args.format == "sarif":
        rendered = format_sarif_report(report)
    else:
        rendered = format_markdown_report(report)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Unable to write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
