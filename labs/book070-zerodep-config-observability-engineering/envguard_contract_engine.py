#!/usr/bin/env python3
"""
envguard_contract_engine.py — Zero-Dependency .env Configuration Contract
Governance, Schema Drift Interception, and Secret Hygiene Engine.

Pure Python 3.11+ Standard Library implementation accompanying:
  Book70: Zero-Dependency Config & Observability Engineering (Laabe Studio)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

__all__ = [
    "EnvParseDiagnostic",
    "EnvParseResult",
    "FieldRule",
    "ConfigSchema",
    "ValidationFinding",
    "ValidationReport",
    "DriftItem",
    "DriftReport",
    "parse_dotenv",
    "shannon_entropy",
    "looks_like_secret",
    "validate_config",
    "diff_environment_matrix",
    "fingerprint_contract",
    "redact_config",
    "main",
]

KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SECRET_KEY_HINTS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "SIGNING_KEY",
    "CLIENT_SECRET",
    "WEBHOOK_KEY",
    "AUTH_KEY",
    "DSN",
)
SECRET_VALUE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "replace_me",
    "your_api_key",
    "your_secret_here",
    "placeholder",
    "example",
    "todo",
    "dummy",
    "xxx",
    "123456",
}


@dataclass(frozen=True)
class EnvParseDiagnostic:
    code: str
    line: int
    message: str
    key: str = ""


@dataclass
class EnvParseResult:
    values: Dict[str, str] = field(default_factory=dict)
    line_numbers: Dict[str, int] = field(default_factory=dict)
    diagnostics: List[EnvParseDiagnostic] = field(default_factory=list)
    duplicate_keys: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class FieldRule:
    name: str
    field_type: str = "str"  # str, int, float, bool, url, port, enum, email
    required: bool = True
    default: Optional[str] = None
    allowed_values: Tuple[str, ...] = ()
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    regex: Optional[str] = None
    secret: bool = False
    require_https: bool = False
    description: str = ""

    @classmethod
    def from_dict(cls, name: str, raw: Mapping[str, Any]) -> "FieldRule":
        allowed = tuple(str(v) for v in raw.get("allowed_values", ()))
        return cls(
            name=name,
            field_type=str(raw.get("type", "str")).lower(),
            required=bool(raw.get("required", True)),
            default=None if raw.get("default") is None else str(raw["default"]),
            allowed_values=allowed,
            min_value=raw.get("min_value"),
            max_value=raw.get("max_value"),
            min_length=raw.get("min_length"),
            max_length=raw.get("max_length"),
            regex=raw.get("regex"),
            secret=bool(raw.get("secret", False)),
            require_https=bool(raw.get("require_https", False)),
            description=str(raw.get("description", "")),
        )


@dataclass(frozen=True)
class ConfigSchema:
    version: str
    fields: Dict[str, FieldRule]
    allow_unknown: bool = False

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ConfigSchema":
        version = str(raw.get("version", "1.0"))
        allow_unknown = bool(raw.get("allow_unknown", False))
        raw_fields = raw.get("fields", {})
        fields = {
            str(k): FieldRule.from_dict(str(k), v)
            for k, v in raw_fields.items()
        }
        return cls(version=version, fields=fields, allow_unknown=allow_unknown)

    @classmethod
    def from_json_file(cls, path: Path) -> "ConfigSchema":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(data)


@dataclass(frozen=True)
class ValidationFinding:
    code: str
    severity: str  # ERROR or WARN
    key: str
    message: str
    line: int = 0


@dataclass
class ValidationReport:
    environment: str
    passed: bool
    coerced: Dict[str, Any] = field(default_factory=dict)
    findings: List[ValidationFinding] = field(default_factory=list)
    contract_fingerprint: str = ""

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "ERROR")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARN")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "environment": self.environment,
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "contract_fingerprint": self.contract_fingerprint,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "key": f.key,
                    "message": f.message,
                    "line": f.line,
                }
                for f in self.findings
            ],
        }


@dataclass(frozen=True)
class DriftItem:
    key: str
    kind: str  # MISSING_IN_TARGET, EXTRA_IN_TARGET, TYPE_OR_VALUE_DRIFT, SECRET_REUSE
    baseline_env: str
    target_env: str
    detail: str
    severity: str = "ERROR"


@dataclass
class DriftReport:
    baseline_env: str
    compared_envs: List[str]
    items: List[DriftItem] = field(default_factory=list)

    @property
    def has_blocking_drift(self) -> bool:
        return any(item.severity == "ERROR" for item in self.items)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_env": self.baseline_env,
            "compared_envs": self.compared_envs,
            "has_blocking_drift": self.has_blocking_drift,
            "items": [
                {
                    "key": i.key,
                    "kind": i.kind,
                    "baseline_env": i.baseline_env,
                    "target_env": i.target_env,
                    "severity": i.severity,
                    "detail": i.detail,
                }
                for i in self.items
            ],
        }


def _unescape_double_quoted(raw: str) -> str:
    escape_map = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        '"': '"',
        "\\": "\\",
        "$": "$",
    }
    out: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            out.append(escape_map.get(nxt, "\\" + nxt))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_unquoted_inline_comment(raw: str) -> str:
    """Strip inline # comment only when preceded by whitespace (preserving values like COLOR=#1a2b3c)."""
    for idx, ch in enumerate(raw):
        if ch == "#" and idx > 0 and raw[idx - 1].isspace():
            return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_value_token(raw_val: str, lineno: int, key: str, diags: List[EnvParseDiagnostic]) -> str:
    had_leading_space = bool(raw_val) and raw_val[0].isspace()
    val = raw_val.lstrip()
    if not val:
        return ""
    if had_leading_space and val.startswith("#"):
        return ""

    if val[0] in ('"', "'"):
        quote = val[0]
        buf: List[str] = []
        i = 1
        n = len(val)
        closed = False
        while i < n:
            ch = val[i]
            if quote == '"' and ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(val[i + 1])
                i += 2
                continue
            if ch == quote:
                closed = True
                trailing = val[i + 1 :].strip()
                if trailing and not trailing.startswith("#"):
                    diags.append(
                        EnvParseDiagnostic(
                            code="EG-004",
                            line=lineno,
                            key=key,
                            message=f"Unexpected trailing characters after closing quote: {trailing!r}",
                        )
                    )
                break
            buf.append(ch)
            i += 1

        if not closed:
            diags.append(
                EnvParseDiagnostic(
                    code="EG-003",
                    line=lineno,
                    key=key,
                    message=f"Unterminated {quote} quoted value for key {key}",
                )
            )
            return "".join(buf)

        inner = "".join(buf)
        return _unescape_double_quoted(inner) if quote == '"' else inner

    return _strip_unquoted_inline_comment(val)


def parse_dotenv(text: str, *, strict_duplicates: bool = True) -> EnvParseResult:
    """
    Deterministically parse a .env document without touching os.environ.
    Supports optional `export KEY=VALUE`, single/double quotes, escape sequences,
    inline comments, BOM stripping, and duplicate-key detection.
    """
    result = EnvParseResult()
    if text.startswith("\ufeff"):
        text = text[1:]

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        work = stripped
        if work.startswith("export ") or work.startswith("export\t"):
            work = work[6:].lstrip()

        if "=" not in work:
            result.diagnostics.append(
                EnvParseDiagnostic(
                    code="EG-001",
                    line=lineno,
                    message=f"Malformed assignment (missing '='): {stripped[:60]!r}",
                )
            )
            continue

        raw_key, raw_val = work.split("=", 1)
        key = raw_key.strip()
        if not KEY_PATTERN.match(key):
            result.diagnostics.append(
                EnvParseDiagnostic(
                    code="EG-002",
                    line=lineno,
                    key=key,
                    message=f"Invalid environment variable identifier: {key!r}",
                )
            )
            continue

        parsed_val = _parse_value_token(raw_val, lineno, key, result.diagnostics)
        if key in result.values:
            result.duplicate_keys.append(key)
            if strict_duplicates:
                result.diagnostics.append(
                    EnvParseDiagnostic(
                        code="EG-005",
                        line=lineno,
                        key=key,
                        message=f"Duplicate key {key!r} (previously defined on line {result.line_numbers[key]})",
                    )
                )
        result.values[key] = parsed_val
        result.line_numbers[key] = lineno

    return result


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def looks_like_secret(key: str, value: str) -> Tuple[bool, str]:
    """Detect whether a key/value pair looks like a real production credential."""
    if not value:
        return False, ""
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(value):
            return True, f"matches_pattern:{label}"
    upper_key = key.upper()
    if any(hint in upper_key for hint in SECRET_KEY_HINTS):
        if len(value) >= 16 and shannon_entropy(value) >= 3.4:
            return True, "secret_key_high_entropy"
    if len(value) >= 28 and " " not in value and shannon_entropy(value) >= 4.2:
        return True, "high_entropy_token"
    return False, ""


def _coerce_value(rule: FieldRule, raw: str, lineno: int) -> Tuple[Any, List[ValidationFinding]]:
    findings: List[ValidationFinding] = []
    ftype = rule.field_type
    coerced: Any = raw

    if ftype == "int":
        if not re.fullmatch(r"[+-]?\d+", raw.strip()):
            findings.append(ValidationFinding("EG-011", "ERROR", rule.name, f"Expected integer, got {raw!r}", lineno))
            return None, findings
        coerced = int(raw.strip())
    elif ftype == "float":
        try:
            coerced = float(raw.strip())
            if math.isnan(coerced) or math.isinf(coerced):
                raise ValueError("non-finite")
        except ValueError:
            findings.append(ValidationFinding("EG-012", "ERROR", rule.name, f"Expected finite float, got {raw!r}", lineno))
            return None, findings
    elif ftype == "bool":
        low = raw.strip().lower()
        if low in ("true", "1", "yes", "on"):
            coerced = True
        elif low in ("false", "0", "no", "off"):
            coerced = False
        else:
            findings.append(ValidationFinding("EG-013", "ERROR", rule.name, f"Expected boolean (true/false/1/0), got {raw!r}", lineno))
            return None, findings
    elif ftype == "port":
        if not re.fullmatch(r"\d+", raw.strip()):
            findings.append(ValidationFinding("EG-014", "ERROR", rule.name, f"Expected TCP/UDP port integer, got {raw!r}", lineno))
            return None, findings
        port = int(raw.strip())
        if not (1 <= port <= 65535):
            findings.append(ValidationFinding("EG-014", "ERROR", rule.name, f"Port {port} out of range 1..65535", lineno))
            return None, findings
        coerced = port
    elif ftype == "url":
        parsed = urlparse(raw.strip())
        if parsed.scheme not in ("http", "https", "postgres", "postgresql", "redis", "rediss", "sqlite") or not parsed.netloc:
            findings.append(ValidationFinding("EG-015", "ERROR", rule.name, f"Invalid URL {raw!r}", lineno))
            return None, findings
        if rule.require_https and parsed.scheme != "https":
            findings.append(ValidationFinding("EG-016", "ERROR", rule.name, f"HTTPS is required for {rule.name}, got scheme {parsed.scheme!r}", lineno))
        coerced = raw.strip()
    elif ftype == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", raw.strip()):
            findings.append(ValidationFinding("EG-017", "ERROR", rule.name, f"Invalid email address {raw!r}", lineno))
            return None, findings
        coerced = raw.strip()
    elif ftype == "enum":
        if raw not in rule.allowed_values:
            findings.append(
                ValidationFinding(
                    "EG-018",
                    "ERROR",
                    rule.name,
                    f"Value {raw!r} not in allowed enum set {rule.allowed_values}",
                    lineno,
                )
            )
            return None, findings
        coerced = raw
    elif ftype == "str":
        coerced = raw
    else:
        findings.append(ValidationFinding("EG-019", "ERROR", rule.name, f"Unsupported schema field type {ftype!r}", lineno))
        return None, findings

    # Numeric bounds
    if ftype in ("int", "float", "port") and coerced is not None:
        if rule.min_value is not None and coerced < rule.min_value:
            findings.append(ValidationFinding("EG-020", "ERROR", rule.name, f"Value {coerced} < min_value {rule.min_value}", lineno))
        if rule.max_value is not None and coerced > rule.max_value:
            findings.append(ValidationFinding("EG-020", "ERROR", rule.name, f"Value {coerced} > max_value {rule.max_value}", lineno))

    # String length & regex
    if isinstance(coerced, str):
        if rule.min_length is not None and len(coerced) < rule.min_length:
            findings.append(ValidationFinding("EG-021", "ERROR", rule.name, f"Length {len(coerced)} < min_length {rule.min_length}", lineno))
        if rule.max_length is not None and len(coerced) > rule.max_length:
            findings.append(ValidationFinding("EG-021", "ERROR", rule.name, f"Length {len(coerced)} > max_length {rule.max_length}", lineno))
        if rule.regex and not re.search(rule.regex, coerced):
            findings.append(ValidationFinding("EG-022", "ERROR", rule.name, f"Value fails regex constraint {rule.regex!r}", lineno))

    return coerced, findings


def fingerprint_contract(schema: ConfigSchema, values: Mapping[str, str]) -> str:
    """
    Produce a deterministic SHA-256 fingerprint of the active configuration contract.
    Secret values are hashed individually rather than serialized in plaintext.
    """
    canonical: Dict[str, Any] = {
        "schema_version": schema.version,
        "keys": {},
    }
    for key in sorted(values.keys()):
        rule = schema.fields.get(key)
        is_secret = bool(rule and rule.secret) or any(h in key.upper() for h in SECRET_KEY_HINTS)
        raw = values[key]
        if is_secret:
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            canonical["keys"][key] = f"sha256:{digest}"
        else:
            canonical["keys"][key] = raw
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def redact_config(schema: ConfigSchema, values: Mapping[str, str]) -> Dict[str, str]:
    """Return a display-safe dictionary with all secrets and high-entropy tokens masked."""
    out: Dict[str, str] = {}
    for key in sorted(values.keys()):
        raw = values[key]
        rule = schema.fields.get(key)
        secret_flag, _ = looks_like_secret(key, raw)
        if (rule and rule.secret) or secret_flag:
            if len(raw) <= 6:
                out[key] = "***REDACTED***"
            else:
                out[key] = f"{raw[:2]}***{raw[-2:]} (len={len(raw)})"
        else:
            out[key] = raw
    return out


def validate_config(
    env_result: EnvParseResult,
    schema: ConfigSchema,
    *,
    environment: str = "production",
    enforce_secret_hygiene: bool = True,
) -> ValidationReport:
    """Validate parsed .env entries against a declarative ConfigSchema."""
    findings: List[ValidationFinding] = []
    coerced: Dict[str, Any] = {}

    # Propagate parser diagnostics as blocking errors
    for diag in env_result.diagnostics:
        findings.append(ValidationFinding(diag.code, "ERROR", diag.key or "<parse>", diag.message, diag.line))

    effective_values = dict(env_result.values)

    # Check declared schema rules
    for name, rule in schema.fields.items():
        lineno = env_result.line_numbers.get(name, 0)
        if name not in env_result.values or env_result.values[name] == "":
            if rule.default is not None:
                effective_values[name] = rule.default
                raw_val = rule.default
            elif rule.required:
                findings.append(ValidationFinding("EG-010", "ERROR", name, f"Missing required configuration key {name!r}", lineno))
                continue
            else:
                coerced[name] = None
                continue
        else:
            raw_val = env_result.values[name]

        val, field_findings = _coerce_value(rule, raw_val, lineno)
        findings.extend(field_findings)
        if not field_findings:
            coerced[name] = val

        # Secret hygiene checks
        if enforce_secret_hygiene:
            if rule.secret:
                if raw_val.strip().lower() in PLACEHOLDER_VALUES:
                    findings.append(
                        ValidationFinding(
                            "EG-023",
                            "ERROR",
                            name,
                            f"Secret key {name!r} contains a forbidden placeholder value",
                            lineno,
                        )
                    )
                elif environment.lower() in ("prod", "production") and (len(raw_val) < 16 or shannon_entropy(raw_val) < 3.2):
                    findings.append(
                        ValidationFinding(
                            "EG-024",
                            "ERROR",
                            name,
                            f"Production secret {name!r} fails minimum entropy/length strength policy",
                            lineno,
                        )
                    )
            else:
                suspected, reason = looks_like_secret(name, raw_val)
                if suspected and reason.startswith("matches_pattern:"):
                    findings.append(
                        ValidationFinding(
                            "EG-023",
                            "WARN",
                            name,
                            f"Non-secret key {name!r} holds credential-like payload ({reason}); mark secret=true",
                            lineno,
                        )
                    )

    # Unknown keys
    for key in sorted(env_result.values.keys()):
        if key not in schema.fields:
            sev = "WARN" if schema.allow_unknown else "ERROR"
            findings.append(
                ValidationFinding(
                    "EG-009",
                    sev,
                    key,
                    f"Undeclared configuration key {key!r} not present in schema v{schema.version}",
                    env_result.line_numbers.get(key, 0),
                )
            )

    passed = all(f.severity != "ERROR" for f in findings)
    fp = fingerprint_contract(schema, effective_values)
    return ValidationReport(
        environment=environment,
        passed=passed,
        coerced=coerced,
        findings=findings,
        contract_fingerprint=fp,
    )


def diff_environment_matrix(
    env_maps: Mapping[str, Mapping[str, str]],
    schema: Optional[ConfigSchema] = None,
    *,
    baseline_env: str = "production",
    forbid_secret_reuse: bool = True,
) -> DriftReport:
    """
    Compare multiple environment maps (e.g., dev, staging, production) against
    a baseline environment to catch missing keys, orphan keys, and cross-env secret reuse.
    """
    if baseline_env not in env_maps:
        raise KeyError(f"Baseline environment {baseline_env!r} not found in matrix")

    base = env_maps[baseline_env]
    compared = [e for e in sorted(env_maps.keys()) if e != baseline_env]
    items: List[DriftItem] = []

    for env_name in compared:
        target = env_maps[env_name]
        base_keys = set(base.keys())
        target_keys = set(target.keys())

        for key in sorted(base_keys - target_keys):
            items.append(
                DriftItem(
                    key=key,
                    kind="MISSING_IN_TARGET",
                    baseline_env=baseline_env,
                    target_env=env_name,
                    severity="ERROR",
                    detail=f"Key {key!r} exists in {baseline_env} but is missing in {env_name}",
                )
            )

        for key in sorted(target_keys - base_keys):
            items.append(
                DriftItem(
                    key=key,
                    kind="EXTRA_IN_TARGET",
                    baseline_env=baseline_env,
                    target_env=env_name,
                    severity="WARN",
                    detail=f"Key {key!r} exists in {env_name} but not in {baseline_env}",
                )
            )

        if forbid_secret_reuse:
            for key in sorted(base_keys & target_keys):
                is_sec = bool(schema and key in schema.fields and schema.fields[key].secret) or any(
                    h in key.upper() for h in SECRET_KEY_HINTS
                )
                if is_sec and base[key] and base[key] == target[key]:
                    items.append(
                        DriftItem(
                            key=key,
                            kind="SECRET_REUSE",
                            baseline_env=baseline_env,
                            target_env=env_name,
                            severity="ERROR",
                            detail=f"Secret key {key!r} reuses identical value across {baseline_env} and {env_name}",
                        )
                    )

    return DriftReport(baseline_env=baseline_env, compared_envs=compared, items=items)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="EnvGuard Zero-Dependency Config Contract CLI")
    parser.add_argument("--env-file", required=True, type=Path, help="Path to .env file")
    parser.add_argument("--schema", required=True, type=Path, help="Path to JSON config schema")
    parser.add_argument("--environment", default="production", help="Target environment name")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    schema = ConfigSchema.from_json_file(args.schema)
    parsed = parse_dotenv(args.env_file.read_text(encoding="utf-8"))
    report = validate_config(parsed, schema, environment=args.environment)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(f"[ENVGUARD {status}] env={report.environment} errors={report.error_count} warnings={report.warning_count} fp={report.contract_fingerprint[:16]}")
        for f in report.findings:
            print(f"  [{f.severity}] {f.code} line={f.line} key={f.key}: {f.message}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
