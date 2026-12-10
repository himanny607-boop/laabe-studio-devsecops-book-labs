#!/usr/bin/env python3
"""Zero-dependency CloudTrail SIEM & Detection-as-Code CLI.

Subcommands:
  - scan            Normalize CloudTrail logs and evaluate detection rules
  - timeline        Reconstruct multi-account incident timeline and blast radius
  - verify-digest   Verify AWS CloudTrail SHA-256 digest chain integrity
  - sarif           Export findings as OASIS SARIF 2.1.0 JSON for CI/CD gates
  - validate-rules  Validate built-in or custom Sigma-style rule schemas

Exit codes:
  0 = Success / gate passed
  1 = Runtime or configuration error
  2 = CI gate violation (findings at/above --fail-on, invalid digest, or invalid rules)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Optional, Sequence

from cloudtrail_normalizer import load_and_normalize, verify_digest_chain
from detection_rule_engine import (
    BUILTIN_RULE_SPECS,
    DetectionEngine,
    DetectionFinding,
    DetectionRule,
    SuppressionRule,
    get_builtin_rules,
    load_rules_from_json,
    validate_ruleset,
)
from timeline_reconstructor import TimelineReconstructor

TOOL_NAME = "CloudTrail-SIEM-DaC"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def load_suppressions_from_json(path: str | Path) -> list[SuppressionRule]:
    """Load suppression policies from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw["suppressions"] if isinstance(raw, dict) and isinstance(raw.get("suppressions"), list) else raw
    if not isinstance(items, list):
        raise ValueError("Suppressions JSON must be a list or {'suppressions': [...]}.")
    return [SuppressionRule(**item) for item in items]


def build_sarif_report(
    findings: list[DetectionFinding],
    rules: list[DetectionRule],
    artifact_uri: str = "cloudtrail-logs",
) -> dict[str, Any]:
    """Construct a strictly compliant OASIS SARIF 2.1.0 JSON report."""
    rule_descriptors: list[dict[str, Any]] = []
    for rule in rules:
        rule_descriptors.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id.replace("-", "_"),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "defaultConfiguration": {
                    "level": SARIF_LEVEL_MAP.get(rule.severity, "warning")
                },
                "properties": {
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "mitreTactics": list(rule.mitre_tactics),
                    "mitreTechniques": list(rule.mitre_techniques),
                    "tags": list(rule.tags),
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for finding in findings:
        if finding.suppressed:
            continue
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {"text": finding.summary or finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": finding.principal_arn or finding.account_id or "aws-principal",
                                "fullyQualifiedName": (
                                    f"aws://{finding.account_id}/{finding.aws_region}/"
                                    f"{finding.event_source}/{finding.event_name}"
                                ),
                                "kind": "cloudResource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.finding_id},
                "properties": {
                    "findingId": finding.finding_id,
                    "severity": finding.severity,
                    "weightedScore": finding.weighted_score,
                    "confidence": finding.confidence,
                    "eventTime": finding.event_time,
                    "accountId": finding.account_id,
                    "awsRegion": finding.aws_region,
                    "principalArn": finding.principal_arn,
                    "sourceIp": finding.source_ip,
                    "eventName": finding.event_name,
                    "eventCount": finding.event_count,
                    "mitreTactics": list(finding.mitre_tactics),
                    "mitreTechniques": list(finding.mitre_techniques),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://example.invalid/book153-cloudtrail-siem",
                        "rules": rule_descriptors,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def exceeds_fail_threshold(findings: list[DetectionFinding], fail_on: Optional[str]) -> bool:
    """Return True if any non-suppressed finding meets or exceeds --fail-on severity."""
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on.lower()]
    return any(
        (not f.suppressed) and SEVERITY_ORDER.get(f.severity, 0) >= threshold
        for f in findings
    )


def _load_engine(rules_path: Optional[str], suppressions_path: Optional[str]) -> DetectionEngine:
    rules = get_builtin_rules()
    if rules_path:
        rules.extend(load_rules_from_json(rules_path))
    suppressions = load_suppressions_from_json(suppressions_path) if suppressions_path else []
    return DetectionEngine(rules=rules, suppressions=suppressions)


def _write_or_print(content: str, output_path: Optional[str]) -> None:
    if output_path:
        Path(output_path).write_text(content, encoding="utf-8")
    else:
        print(content)


def _cmd_scan(args: argparse.Namespace) -> int:
    events = load_and_normalize(args.input)
    engine = _load_engine(args.rules, args.suppressions)
    findings = engine.evaluate(events, include_suppressed=args.include_suppressed)
    payload = {
        "input": str(args.input),
        "events_scanned": len(events),
        "rules_loaded": len(engine.rules),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    _write_or_print(json.dumps(payload, indent=2), args.output)
    return 2 if exceeds_fail_threshold(findings, args.fail_on) else 0


def _cmd_timeline(args: argparse.Namespace) -> int:
    events = load_and_normalize(args.input)
    engine = _load_engine(args.rules, args.suppressions)
    findings = engine.evaluate(events, include_suppressed=False)
    reconstructor = TimelineReconstructor(include_context_events=not args.findings_only)
    timeline = reconstructor.reconstruct(events, findings)
    rendered = timeline.to_markdown() if args.format == "markdown" else timeline.to_json(indent=2)
    _write_or_print(rendered, args.output)
    return 2 if exceeds_fail_threshold(findings, args.fail_on) else 0


def _cmd_verify_digest(args: argparse.Namespace) -> int:
    digest_paths: list[Path] = []
    for raw in args.digests:
        p = Path(raw)
        if p.is_dir():
            digest_paths.extend(
                sorted(f for f in p.rglob("*") if f.is_file() and f.name.endswith((".json", ".json.gz")))
            )
        else:
            digest_paths.append(p)
    result = verify_digest_chain(
        digest_paths,
        log_base_dir=args.log_dir,
        verify_log_hashes=not args.skip_log_hashes,
        preserve_order=args.preserve_order,
    )
    _write_or_print(json.dumps(result.to_dict(), indent=2), args.output)
    return 0 if result.valid else 2


def _cmd_sarif(args: argparse.Namespace) -> int:
    events = load_and_normalize(args.input)
    engine = _load_engine(args.rules, args.suppressions)
    findings = engine.evaluate(events, include_suppressed=False)
    sarif = build_sarif_report(findings, engine.rules, artifact_uri=str(args.input))
    _write_or_print(json.dumps(sarif, indent=2), args.output)
    return 2 if exceeds_fail_threshold(findings, args.fail_on) else 0


def _cmd_validate_rules(args: argparse.Namespace) -> int:
    if args.rules:
        raw = json.loads(Path(args.rules).read_text(encoding="utf-8"))
        rule_dicts = raw["rules"] if isinstance(raw, dict) and isinstance(raw.get("rules"), list) else raw
    else:
        rule_dicts = BUILTIN_RULE_SPECS
    report = validate_ruleset(rule_dicts)
    _write_or_print(json.dumps(report, indent=2), args.output)
    return 0 if report["valid"] else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudtrail-siem",
        description="Zero-dependency AWS CloudTrail SIEM & Detection-as-Code CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common_eval_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("input", help="CloudTrail log file (.json, .jsonl, .json.gz) or directory")
        sp.add_argument("--rules", help="Optional custom Sigma-style JSON rules file")
        sp.add_argument("--suppressions", help="Optional JSON suppressions file")
        sp.add_argument("--output", "-o", help="Optional output file path")
        sp.add_argument(
            "--fail-on",
            choices=["critical", "high", "medium", "low"],
            help="Exit with code 2 if active findings meet or exceed this severity",
        )

    p_scan = sub.add_parser("scan", help="Scan CloudTrail logs with detection rules")
    add_common_eval_args(p_scan)
    p_scan.add_argument(
        "--include-suppressed",
        action="store_true",
        help="Include suppressed findings in JSON output",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_timeline = sub.add_parser("timeline", help="Reconstruct multi-account incident timeline")
    add_common_eval_args(p_timeline)
    p_timeline.add_argument("--format", choices=["json", "markdown"], default="json")
    p_timeline.add_argument(
        "--findings-only",
        action="store_true",
        help="Only include finding-linked and pivot events in the timeline",
    )
    p_timeline.set_defaults(func=_cmd_timeline)

    p_digest = sub.add_parser("verify-digest", help="Verify AWS CloudTrail SHA-256 digest chain")
    p_digest.add_argument("digests", nargs="+", help="Digest files or directory containing digests")
    p_digest.add_argument("--log-dir", help="Base directory containing referenced CloudTrail logs")
    p_digest.add_argument("--skip-log-hashes", action="store_true")
    p_digest.add_argument("--preserve-order", action="store_true")
    p_digest.add_argument("--output", "-o", help="Optional output file path")
    p_digest.set_defaults(func=_cmd_verify_digest)

    p_sarif = sub.add_parser("sarif", help="Export active findings as OASIS SARIF 2.1.0")
    add_common_eval_args(p_sarif)
    p_sarif.set_defaults(func=_cmd_sarif)

    p_val = sub.add_parser("validate-rules", help="Validate built-in or custom detection rule schemas")
    p_val.add_argument("--rules", help="Path to custom JSON rules file (defaults to 24 built-in rules)")
    p_val.add_argument("--output", "-o", help="Optional output file path")
    p_val.set_defaults(func=_cmd_validate_rules)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return code
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
