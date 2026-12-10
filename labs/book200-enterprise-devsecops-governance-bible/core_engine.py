"""Shared core primitives for the 200th Edition Enterprise DevSecOps Compliance Engine.

100% Python 3.11+ standard library only. Zero external dependencies.
Provides canonical RuleSpec, Finding, DomainAuditResult, deterministic SHA-256
evidence fingerprinting, and safe JSON/lightweight key-value config loading.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

ENGINE_NAME = "EnterpriseDevSecOpsMasterGate"
ENGINE_VERSION = "200.0.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

ALL_FRAMEWORKS: Tuple[str, ...] = (
    "SOC2_Type_II",
    "ISO_27001_2022",
    "HIPAA",
    "PCI_DSS_4_0",
    "EU_AI_Act",
)

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NONE": 0,
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 4,
    "LOW": 1,
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


@dataclass(frozen=True)
class RuleSpec:
    """Metadata specification for a single compliance rule or kill-chain."""

    rule_id: str
    domain: str
    title: str
    severity: str
    description: str
    remediation: str
    frameworks: Dict[str, Tuple[str, ...]]
    cwe: str = "CWE-284"
    tool_ref: str = "LS-115"

    def to_sarif_rule(self) -> Dict[str, Any]:
        tags: List[str] = [self.domain, f"severity:{self.severity}", self.cwe, self.tool_ref]
        for fw_name, controls in self.frameworks.items():
            tags.append(fw_name)
            for ctrl in controls:
                tags.append(f"{fw_name}:{ctrl}")
        return {
            "id": self.rule_id,
            "name": self.rule_id.replace("-", "_"),
            "shortDescription": {"text": self.title},
            "fullDescription": {"text": self.description},
            "help": {
                "text": self.remediation,
                "markdown": f"**Remediation ({self.rule_id})**: {self.remediation}",
            },
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(self.severity, "warning")},
            "properties": {
                "domain": self.domain,
                "severity": self.severity,
                "cwe": self.cwe,
                "toolRef": self.tool_ref,
                "frameworks": {k: list(v) for k, v in self.frameworks.items()},
                "tags": tags,
            },
        }


@dataclass(frozen=True)
class Finding:
    """A single immutable audit finding with deterministic SHA-256 fingerprint."""

    rule_id: str
    domain: str
    title: str
    severity: str
    resource: str
    message: str
    remediation: str
    frameworks: Dict[str, List[str]]
    artifact_uri: str = "config.json"
    evidence: Dict[str, Any] = field(default_factory=dict)
    fingerprint_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain": self.domain,
            "title": self.title,
            "severity": self.severity,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
            "frameworks": self.frameworks,
            "artifact_uri": self.artifact_uri,
            "evidence": self.evidence,
            "fingerprint_sha256": self.fingerprint_sha256,
        }

    def to_sarif_result(self) -> Dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "level": SARIF_LEVEL_MAP.get(self.severity, "warning"),
            "message": {"text": f"[{self.resource}] {self.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": self.artifact_uri},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [
                        {
                            "fullyQualifiedName": self.resource,
                            "kind": "resource",
                        }
                    ],
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": self.fingerprint_sha256,
                "evidenceSha256": self.fingerprint_sha256,
            },
            "properties": {
                "domain": self.domain,
                "severity": self.severity,
                "remediation": self.remediation,
                "frameworks": self.frameworks,
                "evidence": self.evidence,
            },
        }


@dataclass
class DomainAuditResult:
    """Structured result emitted by each individual domain auditor."""

    domain: str
    rules_evaluated: int
    findings: List[Finding]
    passed_rules: List[str]
    failed_rules: List[str]
    evidence_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "rules_evaluated": self.rules_evaluated,
            "findings_count": len(self.findings),
            "passed_rules": self.passed_rules,
            "failed_rules": self.failed_rules,
            "evidence_sha256": self.evidence_sha256,
            "findings": [f.to_dict() for f in self.findings],
        }


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_evidence_fingerprint(
    rule_id: str,
    resource: str,
    evidence: Dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a finding."""
    payload = canonical_json({"rule_id": rule_id, "resource": resource, "evidence": evidence})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_bundle_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 digest over a complete audit artifact."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def make_finding(
    spec: RuleSpec,
    resource: str,
    message: str,
    artifact_uri: str = "config.json",
    evidence: Optional[Dict[str, Any]] = None,
) -> Finding:
    """Construct an immutable Finding bound to a RuleSpec."""
    ev = evidence if evidence is not None else {}
    fp = compute_evidence_fingerprint(spec.rule_id, resource, ev)
    return Finding(
        rule_id=spec.rule_id,
        domain=spec.domain,
        title=spec.title,
        severity=spec.severity,
        resource=resource,
        message=message,
        remediation=spec.remediation,
        frameworks={k: list(v) for k, v in spec.frameworks.items()},
        artifact_uri=artifact_uri,
        evidence=ev,
        fingerprint_sha256=fp,
    )


def summarize_domain(
    domain: str,
    rules: Sequence[RuleSpec],
    findings: List[Finding],
) -> DomainAuditResult:
    """Build a deterministic DomainAuditResult from rule specs and findings."""
    failed_set = {f.rule_id for f in findings}
    failed_rules = [r.rule_id for r in rules if r.rule_id in failed_set]
    passed_rules = [r.rule_id for r in rules if r.rule_id not in failed_set]
    digest = compute_bundle_sha256(
        {
            "domain": domain,
            "failed_rules": failed_rules,
            "fingerprints": [f.fingerprint_sha256 for f in findings],
        }
    )
    return DomainAuditResult(
        domain=domain,
        rules_evaluated=len(rules),
        findings=findings,
        passed_rules=passed_rules,
        failed_rules=failed_rules,
        evidence_sha256=digest,
    )


def _parse_simple_kv_text(raw: str) -> Dict[str, Any]:
    """Minimal zero-dependency parser for flat key: value or key=value snippets."""
    result: Dict[str, Any] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        sep = ":" if ":" in stripped else ("=" if "=" in stripped else None)
        if sep is None:
            continue
        key, val = stripped.split(sep, 1)
        key = key.strip().strip('"').strip("'")
        val = val.strip().strip('"').strip("'")
        lowered = val.lower()
        if lowered == "true":
            parsed: Any = True
        elif lowered == "false":
            parsed = False
        else:
            try:
                parsed = int(val)
            except ValueError:
                try:
                    parsed = float(val)
                except ValueError:
                    parsed = val
        if key:
            result[key] = parsed
    return result


def load_config_file(path: Path) -> Tuple[Dict[str, Any], str]:
    """Load a JSON (or fallback key-value) configuration file safely.

    Raises ValueError on malformed JSON if the file ends in .json or starts with '{'/'['.
    """
    if not path.exists():
        raise FileNotFoundError(f"Target configuration path does not exist: {path}")
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return {}, str(path.name)
    if path.suffix.lower() == ".json" or stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError(f"Expected top-level JSON object in {path}, got {type(data).__name__}")
        return data, str(path.name)
    return _parse_simple_kv_text(stripped), str(path.name)


def extract_section(config: Dict[str, Any], section_keys: Iterable[str]) -> Dict[str, Any]:
    """Extract a domain sub-dictionary from a unified config or return config directly."""
    if not isinstance(config, dict):
        return {}
    for key in section_keys:
        if key in config and isinstance(config[key], dict):
            return config[key]
    return config


def run_domain_cli(
    auditor_fn: Callable[[Dict[str, Any], str], DomainAuditResult],
    description: str,
    argv: Optional[Sequence[str]] = None,
) -> int:
    """Standard CLI runner shared by all six domain auditors."""
    import argparse

    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--target", required=True, help="Path to JSON configuration file")
    parser.add_argument("--json-out", default="", help="Optional output file for JSON report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
        help="Minimum severity that triggers non-zero exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)
    try:
        cfg, uri = load_config_file(Path(args.target))
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 1

    result = auditor_fn(cfg, uri)
    output_text = json.dumps(result.to_dict(), indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(output_text, encoding="utf-8")
    else:
        print(output_text)

    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold > 0 and any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in result.findings):
        return 2
    return 0
