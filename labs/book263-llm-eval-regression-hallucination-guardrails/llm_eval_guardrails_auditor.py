#!/usr/bin/env python3
"""
Book263 Lab Module 1: Static LLM Evaluation, Prompt & Guardrail Configuration Auditor (LLM001-LLM018).
Zero third-party dependencies (Python 3.11+ stdlib only). Exports JSON & OASIS SARIF 2.1.0 reports.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "LLM001": AuditRule(
        "LLM001",
        "CRITICAL",
        "Determinism",
        "Unpinned floating model tag (:latest or unversioned alias)",
        "Pin an immutable provider snapshot ID (e.g., model-2027-01-15) to prevent silent upstream drift.",
    ),
    "LLM002": AuditRule(
        "LLM002",
        "HIGH",
        "Determinism",
        "Non-deterministic evaluation temperature (> 0.0) in CI harness",
        "Set temperature=0.0 and an explicit integer seed for all CI regression evaluation runs.",
    ),
    "LLM003": AuditRule(
        "LLM003",
        "HIGH",
        "Determinism",
        "Missing deterministic seed in evaluation pipeline configuration",
        "Configure an explicit integer seed (e.g., seed=42) for reproducible baseline vs. candidate comparisons.",
    ),
    "LLM004": AuditRule(
        "LLM004",
        "CRITICAL",
        "Security",
        "Hardcoded LLM API credential detected in prompt/eval config",
        "Inject provider API keys exclusively via runtime environment variables or secret managers.",
    ),
    "LLM005": AuditRule(
        "LLM005",
        "CRITICAL",
        "Security",
        "Raw f-string/interpolation of untrusted user input directly into system prompt",
        "Isolate system instructions in a dedicated system role message and delimit untrusted user inputs.",
    ),
    "LLM006": AuditRule(
        "LLM006",
        "HIGH",
        "Guardrails",
        "Missing max_tokens upper bound on generation call",
        "Enforce an explicit max_tokens cap to prevent runaway token loops and unbounded inference latency.",
    ),
    "LLM007": AuditRule(
        "LLM007",
        "HIGH",
        "Guardrails",
        "Missing network timeout on LLM API client call",
        "Configure explicit connect/read timeout bounds (e.g., timeout=30) with bounded retries.",
    ),
    "LLM008": AuditRule(
        "LLM008",
        "HIGH",
        "Guardrails",
        "Structured output requested without strict JSON schema validation",
        "Enable strict schema validation (response_format / json_schema) and reject unvalidated parses.",
    ),
    "LLM009": AuditRule(
        "LLM009",
        "CRITICAL",
        "Hallucination",
        "RAG synthesis prompt lacks explicit grounding and abstention instruction",
        "Require answers strictly from provided context spans and instruct explicit refusal when evidence is absent.",
    ),
    "LLM010": AuditRule(
        "LLM010",
        "HIGH",
        "Hallucination",
        "Missing citation attribution requirement for retrieved documents",
        "Mandate inline source citations (e.g., [doc_id]) verified against retrieved chunk IDs post-generation.",
    ),
    "LLM011": AuditRule(
        "LLM011",
        "HIGH",
        "Security",
        "Missing prompt-injection / jailbreak pre-filter on untrusted inputs",
        "Run deterministic injection and canary-leakage checks before invoking downstream tool-enabled models.",
    ),
    "LLM012": AuditRule(
        "LLM012",
        "CRITICAL",
        "Privacy",
        "PII redaction disabled before external LLM provider transmission",
        "Enable pre-transmission PII scrubbing (emails, SSNs, PANs, secrets) before external model calls.",
    ),
    "LLM013": AuditRule(
        "LLM013",
        "MEDIUM",
        "Evaluation",
        "Golden evaluation dataset below minimum sample size (< 30 cases)",
        "Curate at least 30 representative and adversarial golden test cases covering every critical slice.",
    ),
    "LLM014": AuditRule(
        "LLM014",
        "HIGH",
        "Evaluation",
        "Missing CI regression pass-rate gate threshold",
        "Define explicit min_pass_rate and max_regression_drop CI gates to block degraded releases.",
    ),
    "LLM015": AuditRule(
        "LLM015",
        "MEDIUM",
        "FinOps",
        "Missing per-request or per-tenant token budget cap",
        "Enforce per-tenant daily token budgets and circuit breakers to prevent runaway inference spend.",
    ),
    "LLM016": AuditRule(
        "LLM016",
        "HIGH",
        "Security",
        "Dangerous eval/exec executed directly on model-generated output",
        "Never pass LLM completions to eval(), exec(), or unsanitized shell calls; use strict typed tool dispatch.",
    ),
    "LLM017": AuditRule(
        "LLM017",
        "MEDIUM",
        "Reliability",
        "Missing fallback / circuit-breaker behavior on provider failure or refusal",
        "Configure deterministic fallback responses or secondary pinned model routing on 429/5xx timeouts.",
    ),
    "LLM018": AuditRule(
        "LLM018",
        "MEDIUM",
        "Observability",
        "Prompt template version / git SHA metadata omitted from eval traces",
        "Tag every evaluation trace with immutable prompt_version, dataset_version, and model_snapshot.",
    ),
}

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    category: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str


def _find_line(text: str, pattern: str) -> int:
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    if not m:
        return 1
    return text.count("\n", 0, m.start()) + 1


def audit_config_dict(cfg: dict[str, Any], source_name: str = "eval_config.json") -> list[AuditFinding]:
    findings: list[AuditFinding] = []

    def add(rule_id: str, msg: str, line: int = 1) -> None:
        r = RULES[rule_id]
        findings.append(
            AuditFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                category=r.category,
                title=r.title,
                message=msg,
                file_path=source_name,
                line=line,
                remediation=r.remediation,
            )
        )

    model = str(cfg.get("model", "")).strip()
    if not model or model.endswith(":latest") or model.endswith("-latest") or not re.search(r"(202\d[-_]?\d{2}|v\d+\.\d+)", model):
        add("LLM001", f"Model identifier '{model or '<empty>'}' is not pinned to an immutable dated snapshot.")

    temp = cfg.get("temperature")
    if temp is None or (isinstance(temp, (int, float)) and float(temp) > 0.0):
        add("LLM002", f"Evaluation temperature is {temp!r}; CI evals require temperature=0.0.")

    if not isinstance(cfg.get("seed"), int):
        add("LLM003", "Missing integer 'seed' in evaluation configuration.")

    raw_json = json.dumps(cfg)
    if re.search(r"\b(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|xai-[A-Za-z0-9_-]{16,})\b", raw_json):
        add("LLM004", "Hardcoded provider API key pattern detected inside configuration.")

    sys_prompt = str(cfg.get("system_prompt", ""))
    if re.search(r"\{(user_input|query|raw_prompt)\}", sys_prompt) and not cfg.get("separate_user_role", False):
        add("LLM005", "Untrusted user placeholder interpolated directly inside system_prompt without role isolation.")

    max_tokens = cfg.get("max_tokens")
    if not isinstance(max_tokens, int) or max_tokens <= 0 or max_tokens > 16384:
        add("LLM006", f"Invalid or unbounded max_tokens={max_tokens!r}; set an explicit cap (1..16384).")

    timeout = cfg.get("timeout_seconds")
    if not isinstance(timeout, (int, float)) or float(timeout) <= 0 or float(timeout) > 120:
        add("LLM007", f"Missing or unsafe timeout_seconds={timeout!r}; enforce 1..120s timeout.")

    if cfg.get("expect_json", False) and not cfg.get("json_schema"):
        add("LLM008", "expect_json=True configured without an explicit 'json_schema' contract.")

    if cfg.get("rag_enabled", False):
        lower_sp = sys_prompt.lower()
        if not ("context" in lower_sp and ("refuse" in lower_sp or "insufficient" in lower_sp or "do not know" in lower_sp or "cannot answer" in lower_sp)):
            add("LLM009", "RAG mode enabled without explicit context-only grounding and abstention rule in system_prompt.")
        if not cfg.get("require_citations", False):
            add("LLM010", "RAG mode enabled without require_citations=True attribution enforcement.")

    if not cfg.get("injection_filter_enabled", False):
        add("LLM011", "Prompt-injection pre-filter is not enabled (injection_filter_enabled=False).")

    if not cfg.get("pii_redaction_enabled", False):
        add("LLM012", "Pre-transmission PII redaction is disabled (pii_redaction_enabled=False).")

    ds_size = cfg.get("golden_dataset_size", 0)
    if not isinstance(ds_size, int) or ds_size < 30:
        add("LLM013", f"golden_dataset_size={ds_size!r} is below minimum recommended 30 cases.")

    gates = cfg.get("ci_gates", {})
    if not isinstance(gates, dict) or "min_pass_rate" not in gates or "max_regression_drop" not in gates:
        add("LLM014", "Missing ci_gates.min_pass_rate or ci_gates.max_regression_drop release gates.")

    budget = cfg.get("token_budget_daily")
    if not isinstance(budget, int) or budget <= 0:
        add("LLM015", "Missing positive token_budget_daily FinOps circuit breaker.")

    if cfg.get("allow_dynamic_code_exec", False):
        add("LLM016", "allow_dynamic_code_exec=True permits unsafe execution of LLM-generated code.")

    if not cfg.get("fallback_policy"):
        add("LLM017", "Missing fallback_policy for provider 429/5xx or guardrail refusal handling.")

    if not cfg.get("prompt_version") or not cfg.get("dataset_version"):
        add("LLM018", "Missing prompt_version and/or dataset_version traceability metadata.")

    return findings


def audit_source_text(text: str, source_name: str = "pipeline.py") -> list[AuditFinding]:
    findings: list[AuditFinding] = []

    def add(rule_id: str, msg: str, pattern: str) -> None:
        r = RULES[rule_id]
        findings.append(
            AuditFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                category=r.category,
                title=r.title,
                message=msg,
                file_path=source_name,
                line=_find_line(text, pattern),
                remediation=r.remediation,
            )
        )

    if re.search(r"model\s*[:=]\s*['\"][^'\"]+(:latest|-latest)['\"]", text, re.IGNORECASE):
        add("LLM001", "Floating ':latest' or '-latest' model reference found in source.", r"(:latest|-latest)")

    m_temp = re.search(r"temperature\s*[:=]\s*([0-9]+\.[0-9]+|[1-9][0-9]*)", text)
    if m_temp and float(m_temp.group(1)) > 0.0:
        add("LLM002", f"Non-zero temperature={m_temp.group(1)} detected in evaluation source.", r"temperature\s*[:=]")

    if re.search(r"\b(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|xai-[A-Za-z0-9_-]{16,})\b", text):
        add("LLM004", "Hardcoded LLM provider API key literal found in source code.", r"(sk-|AIza|xai-)")

    if re.search(r"system_prompt\s*=\s*f['\"].*\{(user_input|query|prompt)\}", text):
        add("LLM005", "f-string interpolates untrusted user input directly into system_prompt.", r"system_prompt\s*=\s*f")

    if re.search(r"\b(eval|exec)\s*\(\s*(llm_output|completion|response_text|model_reply)", text):
        add("LLM016", "Dynamic eval()/exec() called directly on model output.", r"\b(eval|exec)\s*\(")

    if re.search(r"pii_redaction_enabled\s*[:=]\s*(False|false)", text):
        add("LLM012", "PII redaction explicitly disabled in pipeline source.", r"pii_redaction_enabled")

    if re.search(r"injection_filter_enabled\s*[:=]\s*(False|false)", text):
        add("LLM011", "Prompt injection filter explicitly disabled in pipeline source.", r"injection_filter_enabled")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
    }


def export_sarif(findings: list[AuditFinding], tool_version: str = "2.11.0") -> dict[str, Any]:
    rules_meta = []
    for r in RULES.values():
        rules_meta.append(
            {
                "id": r.rule_id,
                "name": r.rule_id,
                "shortDescription": {"text": r.title},
                "help": {"text": r.remediation},
                "properties": {"category": r.category, "severity": r.severity},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-llm-eval-guardrails-auditor",
                        "version": tool_version,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book263 LLM Eval & Guardrails Static Auditor (LLM001-LLM018)")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 audit rules as JSON")
    parser.add_argument("--config", type=str, help="Path to JSON evaluation/guardrail config file")
    parser.add_argument("--source", type=str, help="Path to Python/YAML pipeline source file")
    parser.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES.values()], indent=2))
        return 0

    findings: list[AuditFinding] = []
    if args.config:
        p = Path(args.config)
        cfg = json.loads(p.read_text(encoding="utf-8"))
        findings.extend(audit_config_dict(cfg, source_name=p.name))
    if args.source:
        p = Path(args.source)
        findings.extend(audit_source_text(p.read_text(encoding="utf-8"), source_name=p.name))

    if args.format == "sarif":
        print(json.dumps(export_sarif(findings), indent=2))
    else:
        summary = compute_readiness_score(findings)
        payload = {"summary": summary, "findings": [asdict(f) for f in findings]}
        print(json.dumps(payload, indent=2))
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
