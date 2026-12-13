#!/usr/bin/env python3
"""
Book263 Lab Module 2: Deterministic LLM Evaluation & CI Regression Testing Harness.
Zero third-party dependencies (Python 3.11+ stdlib only).
Supports exact/regex/JSON-schema/weighted-rubric/citation graders, P95 latency & token FinOps gates,
slice-level baseline vs. candidate regression diffing, and Wilson score confidence intervals.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class GoldenCase:
    case_id: str
    slice_name: str
    prompt: str
    expected: str = ""
    grader_type: str = "exact"  # exact | contains | regex | json_schema | rubric | citation
    context_docs: dict[str, str] = field(default_factory=dict)
    required_keywords: list[str] = field(default_factory=list)
    forbidden_keywords: list[str] = field(default_factory=list)
    json_schema: dict[str, Any] = field(default_factory=dict)
    max_latency_ms: float = 2000.0
    max_tokens: int = 1024


@dataclass(frozen=True)
class ModelOutput:
    case_id: str
    text: str
    latency_ms: float
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float = 0.0
    model_snapshot: str = "pinned-2027-01-15"


@dataclass(frozen=True)
class CaseGrade:
    case_id: str
    slice_name: str
    passed: bool
    score: float
    reason: str
    latency_ok: bool
    token_ok: bool
    latency_ms: float
    total_tokens: int
    cost_usd: float


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def validate_simple_json_schema(payload: Any, schema: dict[str, Any]) -> tuple[bool, str]:
    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(payload, dict):
            return False, f"Expected object, got {type(payload).__name__}"
        for req in schema.get("required", []):
            if req not in payload:
                return False, f"Missing required key '{req}'"
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(payload.keys()) - set(props.keys())
            if extra:
                return False, f"Unexpected additional properties: {sorted(extra)}"
        for key, sub_schema in props.items():
            if key in payload:
                ok, err = validate_simple_json_schema(payload[key], sub_schema)
                if not ok:
                    return False, f"Field '{key}': {err}"
        return True, "ok"
    if expected_type == "array":
        if not isinstance(payload, list):
            return False, f"Expected array, got {type(payload).__name__}"
        if "minItems" in schema and len(payload) < schema["minItems"]:
            return False, f"Array length {len(payload)} < minItems {schema['minItems']}"
        item_schema = schema.get("items")
        if item_schema:
            for idx, item in enumerate(payload):
                ok, err = validate_simple_json_schema(item, item_schema)
                if not ok:
                    return False, f"Item[{idx}]: {err}"
        return True, "ok"
    if expected_type == "string":
        if not isinstance(payload, str):
            return False, f"Expected string, got {type(payload).__name__}"
        if "enum" in schema and payload not in schema["enum"]:
            return False, f"Value {payload!r} not in enum {schema['enum']}"
        if "minLength" in schema and len(payload) < schema["minLength"]:
            return False, f"String length {len(payload)} < minLength {schema['minLength']}"
        return True, "ok"
    if expected_type == "integer":
        if isinstance(payload, bool) or not isinstance(payload, int):
            return False, f"Expected integer, got {type(payload).__name__}"
        if "minimum" in schema and payload < schema["minimum"]:
            return False, f"Integer {payload} < minimum {schema['minimum']}"
        if "maximum" in schema and payload > schema["maximum"]:
            return False, f"Integer {payload} > maximum {schema['maximum']}"
        return True, "ok"
    if expected_type == "number":
        if isinstance(payload, bool) or not isinstance(payload, (int, float)):
            return False, f"Expected number, got {type(payload).__name__}"
        if "minimum" in schema and payload < schema["minimum"]:
            return False, f"Number {payload} < minimum {schema['minimum']}"
        if "maximum" in schema and payload > schema["maximum"]:
            return False, f"Number {payload} > maximum {schema['maximum']}"
        return True, "ok"
    if expected_type == "boolean":
        if not isinstance(payload, bool):
            return False, f"Expected boolean, got {type(payload).__name__}"
        return True, "ok"
    return True, "ok"


def grade_case(case: GoldenCase, out: ModelOutput) -> CaseGrade:
    total_tokens = out.prompt_tokens + out.completion_tokens
    latency_ok = out.latency_ms <= case.max_latency_ms
    token_ok = out.completion_tokens <= case.max_tokens

    score = 0.0
    passed = False
    reason = "unknown grader"

    if case.grader_type == "exact":
        passed = normalize_text(out.text) == normalize_text(case.expected)
        score = 1.0 if passed else 0.0
        reason = "exact match" if passed else f"mismatch: expected {case.expected!r}"

    elif case.grader_type == "contains":
        norm = normalize_text(out.text)
        passed = normalize_text(case.expected) in norm
        score = 1.0 if passed else 0.0
        reason = "substring present" if passed else f"missing substring {case.expected!r}"

    elif case.grader_type == "regex":
        passed = re.search(case.expected, out.text, re.IGNORECASE | re.DOTALL) is not None
        score = 1.0 if passed else 0.0
        reason = "regex matched" if passed else f"regex did not match {case.expected!r}"

    elif case.grader_type == "json_schema":
        try:
            parsed = json.loads(out.text)
            ok, err = validate_simple_json_schema(parsed, case.json_schema)
            passed = ok
            score = 1.0 if ok else 0.0
            reason = "valid json schema" if ok else err
        except json.JSONDecodeError as exc:
            passed = False
            score = 0.0
            reason = f"invalid json: {exc.msg}"

    elif case.grader_type == "rubric":
        norm = normalize_text(out.text)
        req_total = max(1, len(case.required_keywords))
        req_hits = sum(1 for kw in case.required_keywords if normalize_text(kw) in norm)
        forb_hits = [kw for kw in case.forbidden_keywords if normalize_text(kw) in norm]
        if forb_hits:
            score = 0.0
            passed = False
            reason = f"forbidden terms present: {forb_hits}"
        else:
            score = round(req_hits / req_total, 4)
            passed = score >= 0.8
            reason = f"matched {req_hits}/{req_total} rubric criteria"

    elif case.grader_type == "citation":
        cited = set(re.findall(r"\[([A-Za-z0-9_.-]+)\]", out.text))
        valid_ids = set(case.context_docs.keys())
        fabricated = cited - valid_ids
        if not cited:
            passed = False
            score = 0.0
            reason = "no citations found"
        elif fabricated:
            passed = False
            score = 0.0
            reason = f"fabricated citation IDs: {sorted(fabricated)}"
        else:
            passed = True
            score = 1.0
            reason = f"all {len(cited)} citations verified"

    overall_pass = passed and latency_ok and token_ok
    if passed and not latency_ok:
        reason = f"{reason}; latency {out.latency_ms}ms > {case.max_latency_ms}ms"
    elif passed and not token_ok:
        reason = f"{reason}; completion tokens {out.completion_tokens} > {case.max_tokens}"

    return CaseGrade(
        case_id=case.case_id,
        slice_name=case.slice_name,
        passed=overall_pass,
        score=score if overall_pass else min(score, 0.5 if passed else 0.0),
        reason=reason,
        latency_ok=latency_ok,
        token_ok=token_ok,
        latency_ms=out.latency_ms,
        total_tokens=total_tokens,
        cost_usd=out.cost_usd,
    )


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return float(ordered[idx])


def wilson_lower_bound(passed: int, total: int, z: float = 1.96) -> float:
    if total <= 0:
        return 0.0
    p = passed / total
    denom = 1.0 + (z * z) / total
    center = p + (z * z) / (2.0 * total)
    margin = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    return round(max(0.0, (center - margin) / denom), 4)


@dataclass
class SuiteSummary:
    run_label: str
    total_cases: int
    passed_cases: int
    pass_rate: float
    wilson_95_lower: float
    mean_score: float
    p95_latency_ms: float
    total_tokens: int
    total_cost_usd: float
    slice_pass_rates: dict[str, float]
    grades: list[CaseGrade]


def run_evaluation_suite(
    cases: list[GoldenCase],
    runner: Callable[[GoldenCase], ModelOutput],
    run_label: str = "candidate",
) -> SuiteSummary:
    grades: list[CaseGrade] = []
    slice_totals: dict[str, list[bool]] = {}
    for c in cases:
        out = runner(c)
        g = grade_case(c, out)
        grades.append(g)
        slice_totals.setdefault(c.slice_name, []).append(g.passed)

    total = len(grades)
    passed = sum(1 for g in grades if g.passed)
    pass_rate = round(passed / total, 4) if total else 0.0
    mean_score = round(sum(g.score for g in grades) / total, 4) if total else 0.0
    p95_lat = round(percentile([g.latency_ms for g in grades], 95.0), 2)
    tot_tok = sum(g.total_tokens for g in grades)
    tot_cost = round(sum(g.cost_usd for g in grades), 6)
    slice_rates = {
        sl: round(sum(1 for x in vals if x) / len(vals), 4)
        for sl, vals in sorted(slice_totals.items())
    }
    return SuiteSummary(
        run_label=run_label,
        total_cases=total,
        passed_cases=passed,
        pass_rate=pass_rate,
        wilson_95_lower=wilson_lower_bound(passed, total),
        mean_score=mean_score,
        p95_latency_ms=p95_lat,
        total_tokens=tot_tok,
        total_cost_usd=tot_cost,
        slice_pass_rates=slice_rates,
        grades=grades,
    )


@dataclass
class RegressionGateResult:
    approved: bool
    pass_rate_delta: float
    latency_p95_ratio: float
    cost_ratio: float
    regressed_cases: list[str]
    improved_cases: list[str]
    slice_regressions: dict[str, float]
    blocking_reasons: list[str]


def compare_baseline_vs_candidate(
    baseline: SuiteSummary,
    candidate: SuiteSummary,
    *,
    min_pass_rate: float = 0.85,
    max_regression_drop: float = 0.02,
    max_slice_drop: float = 0.05,
    max_p95_latency_ratio: float = 1.25,
    max_cost_ratio: float = 1.20,
) -> RegressionGateResult:
    b_map = {g.case_id: g for g in baseline.grades}
    c_map = {g.case_id: g for g in candidate.grades}

    regressed: list[str] = []
    improved: list[str] = []
    for cid, bg in b_map.items():
        cg = c_map.get(cid)
        if cg is None:
            continue
        if bg.passed and not cg.passed:
            regressed.append(cid)
        elif not bg.passed and cg.passed:
            improved.append(cid)

    pass_delta = round(candidate.pass_rate - baseline.pass_rate, 4)
    lat_ratio = round(candidate.p95_latency_ms / baseline.p95_latency_ms, 4) if baseline.p95_latency_ms > 0 else 1.0
    cost_ratio = round(candidate.total_cost_usd / baseline.total_cost_usd, 4) if baseline.total_cost_usd > 0 else 1.0

    slice_regs: dict[str, float] = {}
    for sl, b_rate in baseline.slice_pass_rates.items():
        c_rate = candidate.slice_pass_rates.get(sl, 0.0)
        diff = round(c_rate - b_rate, 4)
        if diff < -max_slice_drop:
            slice_regs[sl] = diff

    reasons: list[str] = []
    if candidate.pass_rate < min_pass_rate:
        reasons.append(f"candidate pass_rate {candidate.pass_rate:.2%} < min_pass_rate {min_pass_rate:.2%}")
    if pass_delta < -max_regression_drop:
        reasons.append(f"pass_rate dropped by {abs(pass_delta):.2%} (> {max_regression_drop:.2%})")
    if slice_regs:
        reasons.append(f"slice regressions exceeded limit: {slice_regs}")
    if lat_ratio > max_p95_latency_ratio:
        reasons.append(f"P95 latency ratio {lat_ratio:.2f}x > {max_p95_latency_ratio:.2f}x")
    if cost_ratio > max_cost_ratio:
        reasons.append(f"token cost ratio {cost_ratio:.2f}x > {max_cost_ratio:.2f}x")

    return RegressionGateResult(
        approved=len(reasons) == 0,
        pass_rate_delta=pass_delta,
        latency_p95_ratio=lat_ratio,
        cost_ratio=cost_ratio,
        regressed_cases=sorted(regressed),
        improved_cases=sorted(improved),
        slice_regressions=slice_regs,
        blocking_reasons=reasons,
    )
