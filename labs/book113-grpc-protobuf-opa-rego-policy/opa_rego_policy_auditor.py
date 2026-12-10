#!/usr/bin/env python3
"""
opa_rego_policy_auditor.py — Zero-Dependency OPA Rego v1.0 Static Security Auditor
(REGO-001..REGO-020), Cryptographic Bundle Verifier, and Fail-Closed Policy Evaluation Engine.

Companion engineering suite for Book113 (LS-52 RegoGuard Pro).
Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# Rego Structural Parser (Zero-Dependency)
# ---------------------------------------------------------------------------

@dataclass
class RegoRule:
    name: str
    head: str
    body: str
    start_line: int
    end_line: int
    has_if_keyword: bool
    is_partial_set: bool
    uses_contains_keyword: bool
    uses_legacy_eq_head: bool
    is_function: bool = False


@dataclass
class RegoModule:
    filename: str
    package: Optional[str] = None
    package_line: int = 1
    imports: List[Tuple[str, int]] = field(default_factory=list)
    defaults: List[Tuple[str, str, int, str]] = field(default_factory=list)  # (name, value, line, op)
    rules: List[RegoRule] = field(default_factory=list)
    raw_source: str = ""
    stripped_lines: List[str] = field(default_factory=list)


def _strip_rego_comment(line: str) -> str:
    """Strip `# ...` comments outside quoted strings."""
    in_dq = False
    in_bt = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_dq:
            esc = True
            continue
        if ch == '"' and not in_bt:
            in_dq = not in_dq
        elif ch == "`" and not in_dq:
            in_bt = not in_bt
        elif ch == "#" and not in_dq and not in_bt:
            return line[:idx]
    return line


def _extract_string_literals(text: str) -> List[str]:
    lits: List[str] = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|`([^`]*)`', text):
        lits.append(m.group(1) if m.group(1) is not None else m.group(2))
    return lits


def parse_rego_module(source: str, filename: str = "policy.rego") -> RegoModule:
    lines = source.splitlines()
    stripped = [_strip_rego_comment(ln) for ln in lines]
    mod = RegoModule(filename=filename, raw_source=source, stripped_lines=stripped)

    i = 0
    n = len(stripped)
    while i < n:
        ln = stripped[i].strip()
        lineno = i + 1
        if not ln:
            i += 1
            continue

        # package decl
        pm = re.match(r"^package\s+([A-Za-z0-9_.\[\]\"']+)$", ln)
        if pm:
            mod.package = pm.group(1)
            mod.package_line = lineno
            i += 1
            continue

        # import decl
        im = re.match(r"^import\s+(.+)$", ln)
        if im:
            mod.imports.append((im.group(1).strip(), lineno))
            i += 1
            continue

        # default rule decl
        dm = re.match(r"^default\s+([A-Za-z_][A-Za-z0-9_]*)\s*(:=|=)\s*(.+)$", ln)
        if dm:
            mod.defaults.append((dm.group(1), dm.group(3).strip(), lineno, dm.group(2)))
            i += 1
            continue

        # Rule block starting with `{` on this line or inline assignment rule
        if "{" in ln and not ln.startswith("}"):
            brace_idx = ln.find("{")
            head = ln[:brace_idx].strip()
            # Balance braces across lines
            depth = 0
            body_lines: List[str] = []
            start_line = lineno
            j = i
            while j < n:
                cur = stripped[j]
                in_dq = False
                in_bt = False
                esc = False
                for ch in cur:
                    if esc:
                        esc = False
                        continue
                    if ch == "\\" and in_dq:
                        esc = True
                        continue
                    if ch == '"' and not in_bt:
                        in_dq = not in_dq
                    elif ch == "`" and not in_dq:
                        in_bt = not in_bt
                    elif not in_dq and not in_bt:
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                body_lines.append(cur)
                if depth <= 0:
                    break
                j += 1

            full_block = "\n".join(body_lines)
            first_open = full_block.find("{")
            last_close = full_block.rfind("}")
            body_inner = full_block[first_open + 1 : last_close] if last_close > first_open else ""

            name_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", head)
            if name_m:
                rname = name_m.group(1)
                is_fn = bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*\(", head))
                has_if = bool(re.search(r"\bif\b", head))
                uses_contains = bool(re.search(r"\bcontains\b", head))
                # Legacy partial set syntax: deny[msg] { ... } or allow[x] if { ... }
                # Distinguish from partial object: obj[k] := v
                is_legacy_set = bool(
                    re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]\s*(?:if\s*)?$", head)
                )
                is_partial_set = uses_contains or is_legacy_set
                # Assignment rule `foo := { ... }` (object/set literal) vs rule body
                is_obj_literal_head = bool(re.search(r"(:=|=)\s*$", head))
                uses_legacy_eq = bool(
                    re.search(r"(?<![:!<>])=(?![=])", head)
                )
                mod.rules.append(RegoRule(
                    name=rname,
                    head=head,
                    body=body_inner,
                    start_line=start_line,
                    end_line=j + 1,
                    has_if_keyword=(has_if or is_obj_literal_head),
                    is_partial_set=is_partial_set,
                    uses_contains_keyword=uses_contains,
                    uses_legacy_eq_head=uses_legacy_eq,
                    is_function=is_fn,
                ))
            i = j + 1
            continue

        # Single-line assignment rule: `foo := bar` or `foo = bar`
        sm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)\s*(:=|=)\s*(.+)$", ln)
        if sm:
            head_lhs = sm.group(1)
            op = sm.group(2)
            rhs = sm.group(3)
            rname = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", head_lhs).group(1)  # type: ignore[union-attr]
            mod.rules.append(RegoRule(
                name=rname,
                head=f"{head_lhs} {op} {rhs}",
                body=rhs,
                start_line=lineno,
                end_line=lineno,
                has_if_keyword=True,
                is_partial_set=False,
                uses_contains_keyword=False,
                uses_legacy_eq_head=(op == "="),
                is_function="(" in head_lhs,
            ))
        i += 1

    return mod


# ---------------------------------------------------------------------------
# 20-Rule OPA Rego Security & Reliability Static Auditor (REGO-001..REGO-020)
# ---------------------------------------------------------------------------

@dataclass
class RegoFinding:
    rule_id: str
    severity: str   # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    detail: str
    remediation: str
    location: str
    line: int = 1


@dataclass
class RegoAuditReport:
    filename: str
    package: Optional[str]
    rego_v1_compliant: bool
    rule_count: int
    findings: List[RegoFinding] = field(default_factory=list)
    score: int = 100
    exit_code: int = 0
    passed: bool = True

    def rule_ids(self) -> Set[str]:
        return {f.rule_id for f in self.findings}


_REGO_PENALTY = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2}
_ALLOW_RULE_NAMES = {"allow", "authorized", "permit", "can_access"}
_DENY_RULE_NAMES = {"deny", "violations", "violation", "reject", "errors"}
_AUDIT_LOG_NAMES = {"decision_log", "audit_event", "audit_log", "decision_metadata", "decision_record"}
_REDOS_PATTERNS = [
    re.compile(r"\([^)]*[+*][^)]*\)[+*]"),          # nested quantifiers like (a+)+ or (.*)+
    re.compile(r"\([^)]*\|[^)]*\)[+*]{1,2}"),        # quantified alternation
    re.compile(r"\.\*\.\*"),                         # adjacent unbounded wildcards
]
_SECRET_LITERAL_RE = re.compile(
    r"(?:sk_live_|ghp_|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{12,}|"
    r"admin_backdoor|supersecret|hardcoded_token|root_bypass)",
    re.I,
)
_REGO_BUILTINS_AND_KEYWORDS = {
    "true", "false", "null", "not", "if", "in", "some", "every", "contains",
    "else", "as", "with", "input", "data", "count", "startswith", "endswith",
    "contains", "sprintf", "lower", "upper", "trim", "split", "concat",
    "is_string", "is_array", "is_object", "is_number", "is_boolean", "is_set",
    "to_number", "time", "regex", "io", "http", "crypto", "base64", "json",
    "object", "array", "sets", "numbers", "strings", "glob", "net", "walk",
    "trace", "rego", "print", "internal", "units", "uuid", "graph", "bits",
}


class OPARegoPolicyAuditor:
    """20-Rule OPA Rego v1.0 Static Security & Reliability Auditor (REGO-001..REGO-020)."""

    def __init__(self, require_airgapped: bool = True) -> None:
        self.require_airgapped = require_airgapped

    def audit_policy(self, source: str, filename: str = "policy.rego") -> RegoAuditReport:
        mod = parse_rego_module(source, filename=filename)
        findings: List[RegoFinding] = []
        full_stripped = "\n".join(mod.stripped_lines)

        import_targets = {imp for imp, _ in mod.imports}
        has_rego_v1 = "rego.v1" in import_targets
        has_future_kw = any(imp.startswith("future.keywords") for imp in import_targets)

        # REGO-003: Missing `import rego.v1` or using deprecated `future.keywords`
        if not has_rego_v1:
            findings.append(RegoFinding(
                rule_id="REGO-003",
                severity="HIGH",
                title="Missing OPA v1.0 `import rego.v1` declaration",
                detail="Policy omits `import rego.v1`, preventing deterministic OPA v1.0 syntax enforcement.",
                remediation="Add `import rego.v1` immediately below the `package` statement.",
                location=filename,
                line=mod.package_line + 1,
            ))
        if has_future_kw:
            fk_line = next(ln for imp, ln in mod.imports if imp.startswith("future.keywords"))
            findings.append(RegoFinding(
                rule_id="REGO-003",
                severity="HIGH",
                title="Deprecated `import future.keywords` shim detected",
                detail="OPA v1.0 deprecates `import future.keywords.*` in favor of unified `import rego.v1`.",
                remediation="Replace `import future.keywords.*` with `import rego.v1`.",
                location=filename,
                line=fk_line,
            ))

        # REGO-018: Flat or missing package namespace
        if not mod.package or "." not in mod.package:
            findings.append(RegoFinding(
                rule_id="REGO-018",
                severity="MEDIUM",
                title="Missing or flat single-segment Rego package namespace",
                detail=f"Package {mod.package!r} lacks hierarchical namespace isolation (e.g., `org.service.authz`).",
                remediation="Use at least two dotted segments (`package acme.payments.authz`) to prevent bundle rule collisions.",
                location=filename,
                line=mod.package_line,
            ))

        # REGO-001 & REGO-002 & REGO-006 on defaults
        default_map: Dict[str, Tuple[str, int, str]] = {}
        for dname, dval, dline, dop in mod.defaults:
            default_map[dname] = (dval, dline, dop)
            if dname in _ALLOW_RULE_NAMES and dval.strip() == "true":
                findings.append(RegoFinding(
                    rule_id="REGO-001",
                    severity="CRITICAL",
                    title="Fail-Open authorization default detected",
                    detail=f"`default {dname} {dop} true` grants access whenever rules fail to match or evaluate undefined.",
                    remediation=f"Change to fail-closed `default {dname} := false` immediately.",
                    location=f"{filename}:default.{dname}",
                    line=dline,
                ))
            if dop == "=":
                findings.append(RegoFinding(
                    rule_id="REGO-006",
                    severity="MEDIUM",
                    title="Legacy `=` operator used in default assignment",
                    detail=f"`default {dname} = {dval}` uses deprecated `=` instead of strict `:=`.",
                    remediation=f"Replace with `default {dname} := {dval}`.",
                    location=f"{filename}:default.{dname}",
                    line=dline,
                ))

        defined_rule_names = {r.name for r in mod.rules}
        for allow_name in (_ALLOW_RULE_NAMES & defined_rule_names):
            if allow_name not in default_map:
                first_ln = next(r.start_line for r in mod.rules if r.name == allow_name)
                findings.append(RegoFinding(
                    rule_id="REGO-002",
                    severity="HIGH",
                    title="Authorization rule missing explicit fail-closed default",
                    detail=f"Rule `{allow_name}` has no `default {allow_name} := false`, leaving unmatched inputs undefined.",
                    remediation=f"Add `default {allow_name} := false` at top of policy module.",
                    location=f"{filename}:{allow_name}",
                    line=first_ln,
                ))

        # REGO-013: Missing structured deny/violations reason set
        if (_ALLOW_RULE_NAMES & defined_rule_names) and not (_DENY_RULE_NAMES & defined_rule_names):
            findings.append(RegoFinding(
                rule_id="REGO-013",
                severity="MEDIUM",
                title="Missing structured `deny` / `violations` explanation set",
                detail="Policy defines boolean allow rules without a `deny contains msg if { ... }` reason collector.",
                remediation="Add `deny contains msg if { ... }` rules so callers and SIEM pipelines receive machine-readable rejection reasons.",
                location=filename,
                line=mod.package_line,
            ))

        # REGO-014: Missing decision audit log hook
        if (_ALLOW_RULE_NAMES & defined_rule_names) and not (_AUDIT_LOG_NAMES & defined_rule_names):
            findings.append(RegoFinding(
                rule_id="REGO-014",
                severity="MEDIUM",
                title="Missing decision audit log metadata hook",
                detail="Policy omits a structured `decision_log` / `audit_event` rule for immutable authorization telemetry.",
                remediation="Expose a `decision_log := {\"allowed\": allow, \"deny\": deny, \"subject\": ...}` rule for OPA decision logging.",
                location=filename,
                line=mod.package_line,
            ))

        # Rule-by-rule checks
        for rule in mod.rules:
            # REGO-004: Missing `if` keyword in OPA v1 rule body
            if not rule.has_if_keyword and not rule.is_function:
                findings.append(RegoFinding(
                    rule_id="REGO-004",
                    severity="HIGH",
                    title="OPA v1.0 rule body missing mandatory `if` keyword",
                    detail=f"Rule `{rule.head}` omits the `if` keyword before `{{`, which is a syntax error in OPA v1.0+.",
                    remediation=f"Rewrite rule header as `{rule.head} if {{`.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-005: Legacy partial set syntax without `contains`
            if rule.is_partial_set and not rule.uses_contains_keyword:
                findings.append(RegoFinding(
                    rule_id="REGO-005",
                    severity="HIGH",
                    title="OPA v1.0 partial set rule missing `contains` keyword",
                    detail=f"Rule `{rule.head}` uses legacy bracket syntax instead of `contains`, which fails in OPA v1.0+.",
                    remediation=f"Rewrite as `{rule.name} contains <elem> if {{ ... }}`.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-006: Legacy `=` in rule head
            if rule.uses_legacy_eq_head:
                findings.append(RegoFinding(
                    rule_id="REGO-006",
                    severity="MEDIUM",
                    title="Legacy `=` operator used in rule head",
                    detail=f"Rule `{rule.head}` uses unification `=` instead of assignment `:=`.",
                    remediation="Replace `=` with `:=` in the rule head for OPA strict mode compliance.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            body = rule.body

            # REGO-007: Overly broad wildcard principal / role / permission
            if re.search(
                r'(?:role|roles|permission|permissions|scope|scopes|action|method|principal|subject|resource)\w*[^\n]{0,30}(?:==|=|\bin\b)[^\n]{0,20}"\*"',
                body,
                re.I,
            ) or re.search(r'"\*"\s+in\s+input\.\w+', body):
                findings.append(RegoFinding(
                    rule_id="REGO-007",
                    severity="CRITICAL",
                    title="Overly broad wildcard (`*`) authorization grant",
                    detail=f"Rule `{rule.name}` matches wildcard `\"*\"` on role/permission/method/principal, violating least privilege.",
                    remediation="Enumerate explicit action/method allowlists bound to tenant and resource scopes.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-008: Unverified JWT decode
            if "io.jwt.decode(" in body and not re.search(r"io\.jwt\.(verify_|decode_verify)", full_stripped):
                findings.append(RegoFinding(
                    rule_id="REGO-008",
                    severity="CRITICAL",
                    title="Unverified JWT decode (`io.jwt.decode`) without signature verification",
                    detail=f"Rule `{rule.name}` parses JWT claims via `io.jwt.decode()` without calling `io.jwt.verify_*` or `io.jwt.decode_verify`.",
                    remediation="Validate cryptographic signatures and `exp`/`iss`/`aud` claims via `io.jwt.decode_verify(token, constraints)`.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-009: Network side-effect http.send inside authorization rule
            if "http.send(" in body:
                has_timeout = "timeout" in body and "force_cache" in body
                if self.require_airgapped or not has_timeout:
                    findings.append(RegoFinding(
                        rule_id="REGO-009",
                        severity="CRITICAL",
                        title="External network call (`http.send`) inside policy evaluation",
                        detail=f"Rule `{rule.name}` invokes `http.send()`, breaking air-gapped determinism and risking latency cascades or SSRF.",
                        remediation="Push external reference data via signed OPA Bundles (`data.*`) instead of live HTTP calls.",
                        location=f"{filename}:{rule.name}",
                        line=rule.start_line,
                    ))

            # REGO-010: Unsafe or unanchored regex.match
            for rm in re.finditer(r'regex\.match\(\s*(?:"((?:[^"\\]|\\.)*)"|`([^`]*)`)', body):
                pat = rm.group(1) if rm.group(1) is not None else rm.group(2)
                is_redos = any(rx.search(pat) for rx in _REDOS_PATTERNS)
                is_unanchored = not (pat.startswith("^") and pat.endswith("$"))
                if is_redos or is_unanchored:
                    reason = "catastrophic backtracking (ReDoS) structure" if is_redos else "missing `^...$` anchors allowing prefix/suffix bypass"
                    findings.append(RegoFinding(
                        rule_id="REGO-010",
                        severity="HIGH",
                        title="Unsafe or unanchored `regex.match` pattern",
                        detail=f"Rule `{rule.name}` uses regex `{pat}` with {reason}.",
                        remediation="Anchor patterns strictly with `^...$` and eliminate nested quantifiers or use exact set membership.",
                        location=f"{filename}:{rule.name}",
                        line=rule.start_line,
                    ))

            # REGO-011: Implicitly created iteration variable without `some` declaration
            # Detect `foo[idx]` where `idx` is a bare identifier (not `_`, not string/int, not declared via `some idx`)
            declared_some = set(re.findall(r"\bsome\s+([A-Za-z_][A-Za-z0-9_,\s]*)", body))
            declared_vars: Set[str] = set()
            for chunk in declared_some:
                for tok in re.split(r"[,\s]+", chunk.strip()):
                    if tok and tok not in ("in",):
                        declared_vars.add(tok)
            assigned_vars = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:=", body))
            for im in re.finditer(r"\[\s*([a-z][A-Za-z0-9_]*)\s*\]", body):
                ivar = im.group(1)
                if ivar not in declared_vars and ivar not in assigned_vars and ivar not in _REGO_BUILTINS_AND_KEYWORDS:
                    findings.append(RegoFinding(
                        rule_id="REGO-011",
                        severity="HIGH",
                        title="Implicitly bound iteration variable without `some`",
                        detail=f"Rule `{rule.name}` iterates using undeclared variable `{ivar}` inside `[{ivar}]`, risking silent shadowing or OPA strict-mode failure.",
                        remediation=f"Declare `some {ivar} in ...` explicitly before iterating.",
                        location=f"{filename}:{rule.name}",
                        line=rule.start_line,
                    ))
                    break

            # REGO-012: High-complexity Cartesian product join (>= 3 unbounded iterations in one rule)
            wildcard_iters = len(re.findall(r"\[\s*(?:_|[a-z][A-Za-z0-9_]*)\s*\]", body))
            some_in_iters = len(re.findall(r"\bsome\s+[A-Za-z_][A-Za-z0-9_,\s]*\bin\b", body))
            total_iters = wildcard_iters + some_in_iters
            if total_iters >= 3:
                findings.append(RegoFinding(
                    rule_id="REGO-012",
                    severity="HIGH",
                    title="High-complexity Cartesian product iteration inside single rule",
                    detail=f"Rule `{rule.name}` performs {total_iters} collection scans in one body, creating O(N^{total_iters}) evaluation blowup risk.",
                    remediation="Pre-index data into O(1) lookup maps/sets in the policy bundle or split into indexed helper rules.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-015: Hardcoded secret or backdoor bypass literal
            for lit in _extract_string_literals(body):
                if _SECRET_LITERAL_RE.search(lit):
                    findings.append(RegoFinding(
                        rule_id="REGO-015",
                        severity="CRITICAL",
                        title="Hardcoded secret or static bypass principal in policy",
                        detail=f"Rule `{rule.name}` contains hardcoded credential/backdoor literal `{lit[:28]}...`.",
                        remediation="Remove static credentials/bypass accounts; verify short-lived mTLS/SPIFFE or signed JWT identities.",
                        location=f"{filename}:{rule.name}",
                        line=rule.start_line,
                    ))
                    break

            # REGO-017: Unsafe startswith / contains on path or gRPC method without canonical boundary
            for sm in re.finditer(r'(startswith|contains)\(\s*(input\.[A-Za-z0-9_.]+)\s*,\s*"([^"]+)"\s*\)', body):
                fn_name, field_expr, prefix = sm.group(1), sm.group(2), sm.group(3)
                if any(k in field_expr.lower() for k in ("path", "method", "uri", "route", "endpoint")):
                    if fn_name == "contains" or not prefix.endswith("/"):
                        findings.append(RegoFinding(
                            rule_id="REGO-017",
                            severity="HIGH",
                            title="Unsafe prefix/substring matching on route or gRPC method",
                            detail=f"Rule `{rule.name}` uses `{fn_name}({field_expr}, \"{prefix}\")` without trailing delimiter or exact method match, enabling path-confusion bypass.",
                            remediation="Match exact canonical `/package.Service/Method` strings against an explicit set.",
                            location=f"{filename}:{rule.name}",
                            line=rule.start_line,
                        ))

            # REGO-019: Debug trace() or print() left in production policy
            if re.search(r"\b(?:trace|print)\s*\(", body):
                findings.append(RegoFinding(
                    rule_id="REGO-019",
                    severity="MEDIUM",
                    title="Debug `trace()`/`print()` statement left in policy",
                    detail=f"Rule `{rule.name}` calls `trace()` or `print()`, risking sensitive claim leakage and CPU overhead.",
                    remediation="Remove debug statements before committing; rely on structured `decision_log` rules.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

            # REGO-020: Unbounded walk(input) / deep recursion / unchecked object.union on raw input
            if re.search(r"\bwalk\(\s*input\b", body) or re.search(r"\bobject\.union\(\s*data\.[^,]+,\s*input\b", body):
                findings.append(RegoFinding(
                    rule_id="REGO-020",
                    severity="HIGH",
                    title="Unbounded `walk(input)` traversal or untrusted `object.union` merge",
                    detail=f"Rule `{rule.name}` walks arbitrary untrusted `input` or merges untrusted `input` into `data` (DoS / prototype override risk).",
                    remediation="Validate bounded explicit keys on `input` rather than walking or merging arbitrary trees.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))
            if rule.is_function and re.search(rf"\b{re.escape(rule.name)}\s*\(", body):
                findings.append(RegoFinding(
                    rule_id="REGO-020",
                    severity="HIGH",
                    title="Recursive Rego function detected",
                    detail=f"Function `{rule.name}` invokes itself recursively; Rego forbids or risks non-terminating evaluation on cyclic inputs.",
                    remediation="Use bounded `graph.reachable` or pre-computed transitive closure sets in the policy bundle.",
                    location=f"{filename}:{rule.name}",
                    line=rule.start_line,
                ))

        # REGO-016: Missing input type/schema safety guards on deep input.* access
        deep_input_refs = re.findall(r"\binput\.[a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z_][a-zA-Z0-9_]*", full_stripped)
        has_type_guard = bool(
            re.search(r"\b(?:is_string|is_array|is_object|is_number|is_boolean|is_set|count)\(\s*input\.", full_stripped)
            or re.search(r"\bvalid_input\b", full_stripped)
        )
        if deep_input_refs and not has_type_guard:
            findings.append(RegoFinding(
                rule_id="REGO-016",
                severity="HIGH",
                title="Missing input schema/type validation guards",
                detail=f"Policy dereferences nested input paths ({sorted(set(deep_input_refs))[:3]}) without type guards (`is_string`, `is_array`, `valid_input`).",
                remediation="Add a `valid_input` helper asserting required fields with `is_string`/`is_array` before evaluating authorization.",
                location=filename,
                line=mod.package_line,
            ))

        penalty = sum(_REGO_PENALTY.get(f.severity, 2) for f in findings)
        score = max(0, 100 - penalty)
        severities = {f.severity for f in findings}
        if "CRITICAL" in severities or "HIGH" in severities:
            exit_code = 2
        elif "MEDIUM" in severities:
            exit_code = 1
        else:
            exit_code = 0

        v1_rules_failed = {f.rule_id for f in findings} & {"REGO-003", "REGO-004", "REGO-005"}
        return RegoAuditReport(
            filename=filename,
            package=mod.package,
            rego_v1_compliant=(len(v1_rules_failed) == 0),
            rule_count=len(mod.rules),
            findings=findings,
            score=score,
            exit_code=exit_code,
            passed=(exit_code == 0),
        )


# ---------------------------------------------------------------------------
# Cryptographic Policy Bundle Digest & Fail-Closed Evaluation Engine
# ---------------------------------------------------------------------------

def compute_bundle_digest(files: Dict[str, str]) -> str:
    """Compute canonical deterministic SHA-256 over sorted path->content bundle files."""
    h = hashlib.sha256()
    for path in sorted(files.keys()):
        h.update(path.encode("utf-8"))
        h.update(b"\x00")
        h.update(files[path].encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def sign_bundle_manifest(bundle_digest: str, secret_key: bytes) -> str:
    return hmac.new(secret_key, bundle_digest.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_bundle_manifest(files: Dict[str, str], expected_digest: str, signature: str, secret_key: bytes) -> bool:
    actual = compute_bundle_digest(files)
    if not hmac.compare_digest(actual, expected_digest):
        return False
    expected_sig = sign_bundle_manifest(actual, secret_key)
    return hmac.compare_digest(expected_sig, signature)


@dataclass
class PolicyDecision:
    allowed: bool
    decision_id: str
    deny_reasons: List[str] = field(default_factory=list)
    matched_rules: List[str] = field(default_factory=list)
    fail_closed_triggered: bool = False
    eval_duration_us: int = 0
    bundle_digest: str = ""

    def to_audit_log(self, subject: str, method: str) -> Dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "allowed": self.allowed,
            "subject": subject,
            "grpc_method": method,
            "deny_reasons": self.deny_reasons,
            "matched_rules": self.matched_rules,
            "fail_closed_triggered": self.fail_closed_triggered,
            "eval_duration_us": self.eval_duration_us,
            "bundle_digest": self.bundle_digest,
        }


class FailClosedPolicyEngine:
    """
    Deterministic fail-closed policy simulator mirroring OPA v1 evaluation semantics:
    - Default decision is ALWAYS deny (`allowed = False`).
    - Explicit deny rules override any allow rule.
    - Exceptions, missing input fields, or untrusted bundle states fail closed.
    """

    def __init__(self, bundle_digest: str = "", bundle_verified: bool = True) -> None:
        self.bundle_digest = bundle_digest
        self.bundle_verified = bundle_verified
        self._allow_rules: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], bool]]] = []
        self._deny_rules: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], Optional[str]]]] = []
        self.data: Dict[str, Any] = {}

    def load_data(self, data: Dict[str, Any]) -> None:
        self.data = json.loads(json.dumps(data))

    def add_allow_rule(self, name: str, fn: Callable[[Dict[str, Any], Dict[str, Any]], bool]) -> None:
        self._allow_rules.append((name, fn))

    def add_deny_rule(self, name: str, fn: Callable[[Dict[str, Any], Dict[str, Any]], Optional[str]]) -> None:
        self._deny_rules.append((name, fn))

    def evaluate(self, input_doc: Optional[Dict[str, Any]]) -> PolicyDecision:
        t0 = time.perf_counter_ns()
        did = str(uuid.uuid4())

        # Fail closed if bundle signature verification failed or input is malformed
        if not self.bundle_verified:
            return PolicyDecision(
                allowed=False,
                decision_id=did,
                deny_reasons=["bundle_integrity_failed"],
                fail_closed_triggered=True,
                eval_duration_us=(time.perf_counter_ns() - t0) // 1000,
                bundle_digest=self.bundle_digest,
            )

        if not isinstance(input_doc, dict):
            return PolicyDecision(
                allowed=False,
                decision_id=did,
                deny_reasons=["invalid_input_document"],
                fail_closed_triggered=True,
                eval_duration_us=(time.perf_counter_ns() - t0) // 1000,
                bundle_digest=self.bundle_digest,
            )

        deny_reasons: List[str] = []
        matched_allow: List[str] = []
        fail_closed = False

        for name, fn in self._deny_rules:
            try:
                reason = fn(input_doc, self.data)
                if reason:
                    deny_reasons.append(f"{name}:{reason}")
            except Exception as exc:
                deny_reasons.append(f"{name}:eval_error:{type(exc).__name__}")
                fail_closed = True

        for name, fn in self._allow_rules:
            try:
                if fn(input_doc, self.data) is True:
                    matched_allow.append(name)
            except Exception as exc:
                deny_reasons.append(f"{name}:eval_error:{type(exc).__name__}")
                fail_closed = True

        allowed = (len(matched_allow) > 0) and (len(deny_reasons) == 0) and (not fail_closed)
        if not allowed and not deny_reasons:
            deny_reasons.append("default_deny_no_matching_allow_rule")
            fail_closed = True

        return PolicyDecision(
            allowed=allowed,
            decision_id=did,
            deny_reasons=deny_reasons,
            matched_rules=matched_allow,
            fail_closed_triggered=fail_closed,
            eval_duration_us=(time.perf_counter_ns() - t0) // 1000,
            bundle_digest=self.bundle_digest,
        )


def export_rego_sarif(report: RegoAuditReport) -> Dict[str, Any]:
    lvl_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules: Dict[str, str] = {}
    results: List[Dict[str, Any]] = []
    for f in report.findings:
        rules[f.rule_id] = f.title
        results.append({
            "ruleId": f.rule_id,
            "level": lvl_map.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.detail} Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OPARegoPolicyAuditor",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": [{"id": rid, "shortDescription": {"text": t}} for rid, t in sorted(rules.items())],
                }
            },
            "results": results,
        }],
    }
