"""Zero-dependency OpenAPI 3.x and JSON Schema contract governance engine.

Provides structural compatibility diffing with explicit request contravariance
and response covariance rules, deprecation sunset lifecycle auditing, waiver
ledger evaluation, governance scoring, and deterministic CI gate reporting
(JSON, Markdown, and RFC 7807 Problem Details).

Compatible with Python 3.11+ using strictly the Python standard library.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping, Sequence


HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)


class BreakingChangeSeverity(str, Enum):
    """Severity classification for contract evolution findings."""

    BREAKING = "BREAKING"
    WARNING = "WARNING"
    NON_BREAKING = "NON_BREAKING"
    INFO = "INFO"


class SchemaPosition(str, Enum):
    """Variance context for schema compatibility evaluation.

    - REQUEST: Contravariant (widening inputs is safe; narrowing breaks callers).
    - RESPONSE: Covariant (narrowing outputs is safe; widening breaks parsers).
    - SHARED: Invariant (any narrowing or widening may break one side).
    """

    REQUEST = "REQUEST"
    RESPONSE = "RESPONSE"
    SHARED = "SHARED"


class GateDecision(str, Enum):
    """CI merge gate outcome."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


@dataclass(frozen=True)
class ContractDiffFinding:
    """A single contract diff or deprecation audit finding."""

    rule_id: str
    severity: BreakingChangeSeverity
    location: str
    message: str
    old_value: Any = None
    new_value: Any = None
    waived: bool = False
    waiver_id: str | None = None

    def with_waiver(self, waiver_id: str) -> ContractDiffFinding:
        """Return a copy marked as waived with full audit traceability."""
        return ContractDiffFinding(
            rule_id=self.rule_id,
            severity=self.severity,
            location=self.location,
            message=self.message,
            old_value=self.old_value,
            new_value=self.new_value,
            waived=True,
            waiver_id=waiver_id,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into deterministic JSON-compatible mapping."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "location": self.location,
            "message": self.message,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "waived": self.waived,
            "waiver_id": self.waiver_id,
        }


@dataclass(frozen=True)
class DeprecationPolicy:
    """Governance rules for API deprecation and sunset enforcement."""

    min_sunset_notice_days: int = 90
    require_sunset_header: bool = True
    require_successor_link: bool = False
    allow_undeprecated_removal: bool = False


@dataclass(frozen=True)
class WaiverRecord:
    """Time-bounded governance exception for a specific contract finding."""

    waiver_id: str
    rule_id: str
    location_pattern: str
    approved_by: str
    reason: str
    expires_on: date

    def is_active(self, reference_date: date) -> bool:
        """Return True if the waiver has not expired on reference_date."""
        return reference_date <= self.expires_on

    def matches(self, finding: ContractDiffFinding, reference_date: date) -> bool:
        """Check whether this waiver applies to finding on reference_date."""
        if not self.is_active(reference_date):
            return False
        if self.rule_id != "*" and self.rule_id != finding.rule_id:
            return False
        return re.search(self.location_pattern, finding.location) is not None


@dataclass(frozen=True)
class GatePolicy:
    """Merge gate policy thresholds and deprecation enforcement rules."""

    fail_on_breaking: bool = True
    fail_on_warning: bool = False
    max_warnings: int | None = None
    deprecation_policy: DeprecationPolicy = field(default_factory=DeprecationPolicy)


@dataclass(frozen=True)
class ContractGateReport:
    """Complete deterministic CI contract gate evaluation report."""

    base_version: str
    candidate_version: str
    decision: GateDecision
    exit_code: int
    findings: tuple[ContractDiffFinding, ...]
    summary: dict[str, int]
    score: int
    evaluated_at: str
    spec_fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report to a JSON-compatible dictionary."""
        return {
            "base_version": self.base_version,
            "candidate_version": self.candidate_version,
            "decision": self.decision.value,
            "exit_code": self.exit_code,
            "score": self.score,
            "evaluated_at": self.evaluated_at,
            "spec_fingerprint": self.spec_fingerprint,
            "summary": dict(self.summary),
            "findings": [item.to_dict() for item in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize report into canonical deterministic JSON."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def to_markdown(self) -> str:
        """Render a concise pull-request-ready Markdown governance report."""
        lines = [
            f"# API Contract Gate Report ({self.base_version} -> {self.candidate_version})",
            "",
            f"- **Decision**: `{self.decision.value}` (exit code `{self.exit_code}`)",
            f"- **Governance Score**: `{self.score}/100`",
            f"- **Candidate Fingerprint**: `{self.spec_fingerprint[:16]}`",
            f"- **Evaluated At**: `{self.evaluated_at}`",
            "",
            "## Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Breaking (Unwaived) | {self.summary.get('breaking_unwaived', 0)} |",
            f"| Breaking (Waived) | {self.summary.get('breaking_waived', 0)} |",
            f"| Warnings (Unwaived) | {self.summary.get('warnings_unwaived', 0)} |",
            f"| Non-Breaking | {self.summary.get('non_breaking', 0)} |",
            f"| Info | {self.summary.get('info', 0)} |",
            "",
            "## Findings",
            "",
        ]
        if not self.findings:
            lines.append("No contract differences detected.")
        else:
            lines.append("| Severity | Rule | Waived | Location | Message |")
            lines.append("| --- | --- | --- | --- | --- |")
            for item in self.findings:
                waiver_text = item.waiver_id if item.waived else "-"
                lines.append(
                    f"| `{item.severity.value}` | `{item.rule_id}` | "
                    f"`{waiver_text}` | `{item.location}` | {item.message} |"
                )
        return "\n".join(lines) + "\n"

    def to_rfc7807_problem(
        self,
        instance: str = "/ci/api-contract-gate",
        problem_type: str = "https://contracts.internal/problems/breaking-api-change",
    ) -> dict[str, Any]:
        """Build an RFC 7807 Problem Details payload for automated CI consumers."""
        unwaived_breaking = [
            f.to_dict()
            for f in self.findings
            if f.severity == BreakingChangeSeverity.BREAKING and not f.waived
        ]
        if self.decision == GateDecision.FAIL:
            status = 422
            title = "API Contract Compatibility Gate Failed"
            detail = (
                f"Detected {len(unwaived_breaking)} unwaived breaking change(s) "
                f"between {self.base_version} and {self.candidate_version}."
            )
        elif self.decision == GateDecision.WARN:
            status = 200
            title = "API Contract Compatibility Gate Passed With Warnings"
            detail = (
                f"No unwaived breaking changes; "
                f"{self.summary.get('warnings_unwaived', 0)} warning(s) recorded."
            )
        else:
            status = 200
            title = "API Contract Compatibility Gate Passed"
            detail = (
                f"Candidate {self.candidate_version} is backward compatible "
                f"with {self.base_version}."
            )
        return {
            "type": problem_type,
            "title": title,
            "status": status,
            "detail": detail,
            "instance": instance,
            "decision": self.decision.value,
            "score": self.score,
            "spec_fingerprint": self.spec_fingerprint,
            "violations": unwaived_breaking,
        }


def canonical_fingerprint(document: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest of a JSON-compatible document."""
    serialized = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def resolve_json_pointer(
    document: Mapping[str, Any],
    ref: str,
    *,
    _seen: frozenset[str] | None = None,
) -> Any:
    """Resolve a local JSON Pointer reference (`#/...`) with cycle protection."""
    if not ref.startswith("#/"):
        raise ValueError(f"Only local JSON pointers starting with '#/' are supported: {ref}")
    seen = _seen or frozenset()
    if ref in seen:
        raise ValueError(f"Cyclic $ref detected while resolving {ref}")

    current: Any = document
    for raw_segment in ref[2:].split("/"):
        segment = raw_segment.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping) and segment in current:
            current = current[segment]
        else:
            raise KeyError(f"Unresolvable $ref target '{ref}' at segment '{segment}'")

    if isinstance(current, Mapping) and "$ref" in current and isinstance(current["$ref"], str):
        return resolve_json_pointer(document, current["$ref"], _seen=seen | {ref})
    return current


def _parse_iso_date(value: Any) -> date | None:
    """Parse YYYY-MM-DD or ISO-8601 timestamp string into a date, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _extract_type_set(schema: Mapping[str, Any]) -> frozenset[str]:
    """Normalize OpenAPI 3.0 `nullable: true` and 3.1 `type: [...]` into a type set."""
    raw_type = schema.get("type")
    types: set[str] = set()
    if isinstance(raw_type, str):
        types.add(raw_type)
    elif isinstance(raw_type, list):
        for entry in raw_type:
            if isinstance(entry, str):
                types.add(entry)
    elif "properties" in schema:
        types.add("object")
    elif "items" in schema:
        types.add("array")

    if schema.get("nullable") is True:
        types.add("null")
    return frozenset(types)


def _is_type_subset(narrower: frozenset[str], wider: frozenset[str]) -> bool:
    """Return True if every value permitted by narrower is permitted by wider.

    Handles JSON Schema numeric subtyping where `integer` is a subset of `number`.
    """
    if not narrower or not wider:
        return False
    for member in narrower:
        if member in wider:
            continue
        if member == "integer" and "number" in wider:
            continue
        return False
    return True


def _severity_for_tightening(position: SchemaPosition) -> BreakingChangeSeverity:
    """Tightening constraints breaks REQUEST/SHARED, safe for RESPONSE."""
    if position in (SchemaPosition.REQUEST, SchemaPosition.SHARED):
        return BreakingChangeSeverity.BREAKING
    return BreakingChangeSeverity.NON_BREAKING


def _severity_for_widening(position: SchemaPosition) -> BreakingChangeSeverity:
    """Widening value domain is safe for REQUEST, breaks RESPONSE/SHARED."""
    if position == SchemaPosition.REQUEST:
        return BreakingChangeSeverity.NON_BREAKING
    return BreakingChangeSeverity.BREAKING


class SchemaCompatibilityEngine:
    """Recursive JSON Schema / OpenAPI 3.x structural compatibility differ."""

    def __init__(
        self,
        base_doc: Mapping[str, Any] | None = None,
        candidate_doc: Mapping[str, Any] | None = None,
    ) -> None:
        self._base_doc: Mapping[str, Any] = base_doc or {}
        self._candidate_doc: Mapping[str, Any] = candidate_doc or {}

    def _deref(
        self,
        schema: Mapping[str, Any],
        doc: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        if "$ref" in schema and isinstance(schema["$ref"], str):
            resolved = resolve_json_pointer(doc, schema["$ref"])
            if not isinstance(resolved, Mapping):
                raise ValueError(f"$ref {schema['$ref']} did not resolve to an object schema")
            merged = dict(resolved)
            for key, value in schema.items():
                if key != "$ref":
                    merged[key] = value
            return merged
        return schema

    def diff_schemas(
        self,
        base_schema: Mapping[str, Any],
        candidate_schema: Mapping[str, Any],
        position: SchemaPosition,
        location: str,
        *,
        _visited_pairs: frozenset[tuple[str, str]] | None = None,
    ) -> list[ContractDiffFinding]:
        """Compare base_schema against candidate_schema under variance position."""
        visited = _visited_pairs or frozenset()
        pair_key = (
            str(base_schema.get("$ref", "")),
            str(candidate_schema.get("$ref", "")),
        )
        if pair_key[0] and pair_key[1]:
            if pair_key in visited:
                return []
            visited = visited | {pair_key}

        old = self._deref(base_schema, self._base_doc)
        new = self._deref(candidate_schema, self._candidate_doc)
        findings: list[ContractDiffFinding] = []

        # 1. Type evolution (including integer <-> number and nullability)
        old_types = _extract_type_set(old)
        new_types = _extract_type_set(new)
        if old_types != new_types and old_types and new_types:
            old_sub_new = _is_type_subset(old_types, new_types)
            new_sub_old = _is_type_subset(new_types, old_types)
            if old_sub_new and not new_sub_old:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH001",
                        severity=_severity_for_widening(position),
                        location=location,
                        message=(
                            f"Type widened from {sorted(old_types)} to {sorted(new_types)} "
                            f"in {position.value} schema."
                        ),
                        old_value=sorted(old_types),
                        new_value=sorted(new_types),
                    )
                )
            elif new_sub_old and not old_sub_new:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH002",
                        severity=_severity_for_tightening(position),
                        location=location,
                        message=(
                            f"Type narrowed from {sorted(old_types)} to {sorted(new_types)} "
                            f"in {position.value} schema."
                        ),
                        old_value=sorted(old_types),
                        new_value=sorted(new_types),
                    )
                )
            else:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH003",
                        severity=BreakingChangeSeverity.BREAKING,
                        location=location,
                        message=(
                            f"Incompatible type change from {sorted(old_types)} "
                            f"to {sorted(new_types)}."
                        ),
                        old_value=sorted(old_types),
                        new_value=sorted(new_types),
                    )
                )
                return findings

        # 2. Format evolution
        old_format = old.get("format")
        new_format = new.get("format")
        if old_format != new_format:
            if old_format is None and new_format is not None:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH004",
                        severity=_severity_for_tightening(position),
                        location=f"{location}.format",
                        message=f"Added format constraint '{new_format}' in {position.value}.",
                        old_value=old_format,
                        new_value=new_format,
                    )
                )
            elif old_format is not None and new_format is None:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH005",
                        severity=_severity_for_widening(position),
                        location=f"{location}.format",
                        message=f"Removed format constraint '{old_format}' in {position.value}.",
                        old_value=old_format,
                        new_value=new_format,
                    )
                )
            else:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH006",
                        severity=BreakingChangeSeverity.BREAKING,
                        location=f"{location}.format",
                        message=f"Changed format from '{old_format}' to '{new_format}'.",
                        old_value=old_format,
                        new_value=new_format,
                    )
                )

        # 3. Enum evolution
        if "enum" in old or "enum" in new:
            old_enum = list(old.get("enum", []))
            new_enum = list(new.get("enum", []))
            if "enum" in old and "enum" in new:
                removed = [v for v in old_enum if v not in new_enum]
                added = [v for v in new_enum if v not in old_enum]
                if removed:
                    findings.append(
                        ContractDiffFinding(
                            rule_id="SCH007",
                            severity=_severity_for_tightening(position),
                            location=f"{location}.enum",
                            message=f"Removed enum value(s) {removed} in {position.value}.",
                            old_value=old_enum,
                            new_value=new_enum,
                        )
                    )
                if added:
                    findings.append(
                        ContractDiffFinding(
                            rule_id="SCH008",
                            severity=_severity_for_widening(position),
                            location=f"{location}.enum",
                            message=f"Added enum value(s) {added} in {position.value}.",
                            old_value=old_enum,
                            new_value=new_enum,
                        )
                    )
            elif "enum" not in old and "enum" in new:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH009",
                        severity=_severity_for_tightening(position),
                        location=f"{location}.enum",
                        message=f"Introduced enum restriction {new_enum} in {position.value}.",
                        old_value=None,
                        new_value=new_enum,
                    )
                )
            elif "enum" in old and "enum" not in new:
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH010",
                        severity=_severity_for_widening(position),
                        location=f"{location}.enum",
                        message=f"Removed enum restriction {old_enum} in {position.value}.",
                        old_value=old_enum,
                        new_value=None,
                    )
                )

        # 4. Lower and upper bound constraints
        findings.extend(self._diff_bounds(old, new, position, location))

        # 5. additionalProperties strictness
        old_additional = old.get("additionalProperties", True)
        new_additional = new.get("additionalProperties", True)
        if old_additional is not False and new_additional is False:
            findings.append(
                ContractDiffFinding(
                    rule_id="SCH013",
                    severity=_severity_for_tightening(position),
                    location=f"{location}.additionalProperties",
                    message=(
                        f"Disallowed additionalProperties in {position.value} schema."
                    ),
                    old_value=old_additional,
                    new_value=new_additional,
                )
            )
        elif old_additional is False and new_additional is not False:
            findings.append(
                ContractDiffFinding(
                    rule_id="SCH014",
                    severity=(
                        BreakingChangeSeverity.NON_BREAKING
                        if position == SchemaPosition.REQUEST
                        else BreakingChangeSeverity.WARNING
                    ),
                    location=f"{location}.additionalProperties",
                    message=(
                        f"Relaxed additionalProperties from false in {position.value} schema."
                    ),
                    old_value=old_additional,
                    new_value=new_additional,
                )
            )

        # 6. Object properties and required set
        old_props = old.get("properties", {})
        new_props = new.get("properties", {})
        old_required = set(old.get("required", []))
        new_required = set(new.get("required", []))

        if isinstance(old_props, Mapping) and isinstance(new_props, Mapping):
            for prop_name in sorted(old_props):
                prop_loc = f"{location}.properties.{prop_name}"
                if prop_name not in new_props:
                    if position == SchemaPosition.RESPONSE:
                        sev = BreakingChangeSeverity.BREAKING
                    elif new_additional is False or prop_name in old_required:
                        sev = BreakingChangeSeverity.BREAKING
                    else:
                        sev = BreakingChangeSeverity.WARNING
                    findings.append(
                        ContractDiffFinding(
                            rule_id="SCH015",
                            severity=sev,
                            location=prop_loc,
                            message=(
                                f"Removed property '{prop_name}' from {position.value} schema."
                            ),
                            old_value=prop_name,
                            new_value=None,
                        )
                    )
                else:
                    findings.extend(
                        self.diff_schemas(
                            old_props[prop_name],
                            new_props[prop_name],
                            position,
                            prop_loc,
                            _visited_pairs=visited,
                        )
                    )

            for prop_name in sorted(new_props):
                if prop_name not in old_props:
                    prop_loc = f"{location}.properties.{prop_name}"
                    if prop_name in new_required:
                        findings.append(
                            ContractDiffFinding(
                                rule_id="SCH016",
                                severity=_severity_for_tightening(position),
                                location=prop_loc,
                                message=(
                                    f"Added new required property '{prop_name}' "
                                    f"in {position.value} schema."
                                ),
                                old_value=None,
                                new_value=prop_name,
                            )
                        )
                    else:
                        findings.append(
                            ContractDiffFinding(
                                rule_id="SCH017",
                                severity=BreakingChangeSeverity.NON_BREAKING,
                                location=prop_loc,
                                message=(
                                    f"Added optional property '{prop_name}' "
                                    f"in {position.value} schema."
                                ),
                                old_value=None,
                                new_value=prop_name,
                            )
                        )

        # Required transitions on surviving properties
        for prop_name in sorted((new_required - old_required) & set(old_props)):
            findings.append(
                ContractDiffFinding(
                    rule_id="SCH018",
                    severity=_severity_for_tightening(position),
                    location=f"{location}.required.{prop_name}",
                    message=(
                        f"Existing property '{prop_name}' became required in {position.value}."
                    ),
                    old_value=False,
                    new_value=True,
                )
            )
        for prop_name in sorted((old_required - new_required) & set(new_props)):
            findings.append(
                ContractDiffFinding(
                    rule_id="SCH019",
                    severity=_severity_for_widening(position),
                    location=f"{location}.required.{prop_name}",
                    message=(
                        f"Previously required property '{prop_name}' became optional "
                        f"in {position.value}."
                    ),
                    old_value=True,
                    new_value=False,
                )
            )

        # 7. Array item schemas
        if isinstance(old.get("items"), Mapping) and isinstance(new.get("items"), Mapping):
            findings.extend(
                self.diff_schemas(
                    old["items"],
                    new["items"],
                    position,
                    f"{location}.items",
                    _visited_pairs=visited,
                )
            )

        return findings

    def _diff_bounds(
        self,
        old: Mapping[str, Any],
        new: Mapping[str, Any],
        position: SchemaPosition,
        location: str,
    ) -> list[ContractDiffFinding]:
        """Compare numeric, string length, and array item lower/upper bounds."""
        findings: list[ContractDiffFinding] = []
        lower_keys = ("minimum", "exclusiveMinimum", "minLength", "minItems")
        upper_keys = ("maximum", "exclusiveMaximum", "maxLength", "maxItems")

        for key in lower_keys:
            old_val = old.get(key)
            new_val = new.get(key)
            if old_val == new_val:
                continue
            if (old_val is None and new_val is not None) or (
                isinstance(old_val, (int, float))
                and isinstance(new_val, (int, float))
                and new_val > old_val
            ):
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH011",
                        severity=_severity_for_tightening(position),
                        location=f"{location}.{key}",
                        message=(
                            f"Tightened lower bound '{key}' from {old_val} to {new_val} "
                            f"in {position.value}."
                        ),
                        old_value=old_val,
                        new_value=new_val,
                    )
                )
            elif (old_val is not None and new_val is None) or (
                isinstance(old_val, (int, float))
                and isinstance(new_val, (int, float))
                and new_val < old_val
            ):
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH012",
                        severity=_severity_for_widening(position),
                        location=f"{location}.{key}",
                        message=(
                            f"Relaxed lower bound '{key}' from {old_val} to {new_val} "
                            f"in {position.value}."
                        ),
                        old_value=old_val,
                        new_value=new_val,
                    )
                )

        for key in upper_keys:
            old_val = old.get(key)
            new_val = new.get(key)
            if old_val == new_val:
                continue
            if (old_val is None and new_val is not None) or (
                isinstance(old_val, (int, float))
                and isinstance(new_val, (int, float))
                and new_val < old_val
            ):
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH011",
                        severity=_severity_for_tightening(position),
                        location=f"{location}.{key}",
                        message=(
                            f"Tightened upper bound '{key}' from {old_val} to {new_val} "
                            f"in {position.value}."
                        ),
                        old_value=old_val,
                        new_value=new_val,
                    )
                )
            elif (old_val is not None and new_val is None) or (
                isinstance(old_val, (int, float))
                and isinstance(new_val, (int, float))
                and new_val > old_val
            ):
                findings.append(
                    ContractDiffFinding(
                        rule_id="SCH012",
                        severity=_severity_for_widening(position),
                        location=f"{location}.{key}",
                        message=(
                            f"Relaxed upper bound '{key}' from {old_val} to {new_val} "
                            f"in {position.value}."
                        ),
                        old_value=old_val,
                        new_value=new_val,
                    )
                )

        return findings


class OpenAPIContractAuditor:
    """End-to-end OpenAPI 3.x contract diffing, deprecation auditing, and CI gate."""

    def __init__(self, policy: GatePolicy | None = None) -> None:
        self.policy = policy or GatePolicy()

    def audit(
        self,
        base_spec: Mapping[str, Any],
        candidate_spec: Mapping[str, Any],
        *,
        waivers: Sequence[WaiverRecord] = (),
        reference_date: date | None = None,
    ) -> ContractGateReport:
        """Compare base_spec vs candidate_spec and return a deterministic gate report."""
        ref_date = reference_date or datetime.now(timezone.utc).date()
        schema_engine = SchemaCompatibilityEngine(base_spec, candidate_spec)
        raw_findings: list[ContractDiffFinding] = []

        base_paths = base_spec.get("paths", {})
        cand_paths = candidate_spec.get("paths", {})

        # 1. Inspect removed and modified paths
        for path_key in sorted(base_paths):
            base_path_item = base_paths[path_key]
            if path_key not in cand_paths:
                for method in sorted(m for m in base_path_item if m.lower() in HTTP_METHODS):
                    raw_findings.append(
                        self._evaluate_operation_removal(
                            path_key=path_key,
                            method=method,
                            base_op=base_path_item[method],
                            reference_date=ref_date,
                        )
                    )
                continue

            cand_path_item = cand_paths[path_key]
            base_methods = {m.lower(): m for m in base_path_item if m.lower() in HTTP_METHODS}
            cand_methods = {m.lower(): m for m in cand_path_item if m.lower() in HTTP_METHODS}

            for method_lower in sorted(base_methods):
                base_op = base_path_item[base_methods[method_lower]]
                if method_lower not in cand_methods:
                    raw_findings.append(
                        self._evaluate_operation_removal(
                            path_key=path_key,
                            method=method_lower,
                            base_op=base_op,
                            reference_date=ref_date,
                        )
                    )
                    continue

                cand_op = cand_path_item[cand_methods[method_lower]]
                op_loc = f"paths.{path_key}.{method_lower}"

                # Deprecation lifecycle checks on active operations
                raw_findings.extend(
                    self._audit_deprecation_metadata(
                        op_loc=op_loc,
                        base_op=base_op,
                        cand_op=cand_op,
                        reference_date=ref_date,
                    )
                )

                # Parameters
                raw_findings.extend(
                    self._diff_parameters(
                        op_loc=op_loc,
                        base_params=self._collect_parameters(base_path_item, base_op, base_spec),
                        cand_params=self._collect_parameters(
                            cand_path_item, cand_op, candidate_spec
                        ),
                        schema_engine=schema_engine,
                    )
                )

                # Request body
                raw_findings.extend(
                    self._diff_request_body(
                        op_loc=op_loc,
                        base_op=base_op,
                        cand_op=cand_op,
                        schema_engine=schema_engine,
                    )
                )

                # Responses
                raw_findings.extend(
                    self._diff_responses(
                        op_loc=op_loc,
                        base_op=base_op,
                        cand_op=cand_op,
                        schema_engine=schema_engine,
                    )
                )

            # New HTTP methods on existing path
            for method_lower in sorted(cand_methods):
                if method_lower not in base_methods:
                    raw_findings.append(
                        ContractDiffFinding(
                            rule_id="API001",
                            severity=BreakingChangeSeverity.NON_BREAKING,
                            location=f"paths.{path_key}.{method_lower}",
                            message=f"Added operation {method_lower.upper()} {path_key}.",
                            old_value=None,
                            new_value=method_lower,
                        )
                    )

        # 2. New paths
        for path_key in sorted(cand_paths):
            if path_key not in base_paths:
                raw_findings.append(
                    ContractDiffFinding(
                        rule_id="API002",
                        severity=BreakingChangeSeverity.NON_BREAKING,
                        location=f"paths.{path_key}",
                        message=f"Added new path '{path_key}'.",
                        old_value=None,
                        new_value=path_key,
                    )
                )

        # 3. Apply active waivers
        final_findings: list[ContractDiffFinding] = []
        for finding in raw_findings:
            matched_waiver = next(
                (w for w in waivers if w.matches(finding, ref_date)),
                None,
            )
            if matched_waiver is not None:
                final_findings.append(finding.with_waiver(matched_waiver.waiver_id))
            else:
                final_findings.append(finding)

        # 4. Aggregate counts, score, and CI gate decision
        breaking_unwaived = sum(
            1
            for f in final_findings
            if f.severity == BreakingChangeSeverity.BREAKING and not f.waived
        )
        breaking_waived = sum(
            1
            for f in final_findings
            if f.severity == BreakingChangeSeverity.BREAKING and f.waived
        )
        warnings_unwaived = sum(
            1
            for f in final_findings
            if f.severity == BreakingChangeSeverity.WARNING and not f.waived
        )
        non_breaking = sum(
            1 for f in final_findings if f.severity == BreakingChangeSeverity.NON_BREAKING
        )
        info_count = sum(1 for f in final_findings if f.severity == BreakingChangeSeverity.INFO)

        summary = {
            "total": len(final_findings),
            "breaking_unwaived": breaking_unwaived,
            "breaking_waived": breaking_waived,
            "warnings_unwaived": warnings_unwaived,
            "non_breaking": non_breaking,
            "info": info_count,
        }

        raw_score = 100 - (breaking_unwaived * 25) - (warnings_unwaived * 5)
        score = max(0, min(100, raw_score))

        if breaking_unwaived > 0 and self.policy.fail_on_breaking:
            decision = GateDecision.FAIL
            exit_code = 2
        elif (
            warnings_unwaived > 0
            and (
                self.policy.fail_on_warning
                or (
                    self.policy.max_warnings is not None
                    and warnings_unwaived > self.policy.max_warnings
                )
            )
        ):
            decision = GateDecision.FAIL
            exit_code = 1
        elif warnings_unwaived > 0 or breaking_waived > 0:
            decision = GateDecision.WARN
            exit_code = 0
        else:
            decision = GateDecision.PASS
            exit_code = 0

        base_version = str(base_spec.get("info", {}).get("version", "0.0.0"))
        cand_version = str(candidate_spec.get("info", {}).get("version", "0.0.0"))

        return ContractGateReport(
            base_version=base_version,
            candidate_version=cand_version,
            decision=decision,
            exit_code=exit_code,
            findings=tuple(final_findings),
            summary=summary,
            score=score,
            evaluated_at=ref_date.isoformat(),
            spec_fingerprint=canonical_fingerprint(candidate_spec),
        )

    def _evaluate_operation_removal(
        self,
        *,
        path_key: str,
        method: str,
        base_op: Mapping[str, Any],
        reference_date: date,
    ) -> ContractDiffFinding:
        """Audit whether an operation removal honors the deprecation sunset policy."""
        dep_policy = self.policy.deprecation_policy
        loc = f"paths.{path_key}.{method.lower()}"
        was_deprecated = bool(base_op.get("deprecated", False))
        sunset_date = _parse_iso_date(base_op.get("x-sunset"))

        if was_deprecated and sunset_date is not None and reference_date >= sunset_date:
            return ContractDiffFinding(
                rule_id="DEP004",
                severity=BreakingChangeSeverity.INFO,
                location=loc,
                message=(
                    f"Retired previously deprecated operation {method.upper()} {path_key} "
                    f"after sunset date {sunset_date.isoformat()}."
                ),
                old_value=sunset_date.isoformat(),
                new_value=None,
            )

        if was_deprecated and sunset_date is not None and reference_date < sunset_date:
            days_left = (sunset_date - reference_date).days
            return ContractDiffFinding(
                rule_id="DEP003",
                severity=BreakingChangeSeverity.BREAKING,
                location=loc,
                message=(
                    f"Removed deprecated operation {method.upper()} {path_key} "
                    f"{days_left} day(s) before declared sunset {sunset_date.isoformat()}."
                ),
                old_value=sunset_date.isoformat(),
                new_value=None,
            )

        if dep_policy.allow_undeprecated_removal:
            return ContractDiffFinding(
                rule_id="API003",
                severity=BreakingChangeSeverity.WARNING,
                location=loc,
                message=f"Removed operation {method.upper()} {path_key} (undeprecated).",
                old_value=method,
                new_value=None,
            )

        return ContractDiffFinding(
            rule_id="API003",
            severity=BreakingChangeSeverity.BREAKING,
            location=loc,
            message=(
                f"Removed active operation {method.upper()} {path_key} without "
                f"completing a deprecation sunset cycle."
            ),
            old_value=method,
            new_value=None,
        )

    def _audit_deprecation_metadata(
        self,
        *,
        op_loc: str,
        base_op: Mapping[str, Any],
        cand_op: Mapping[str, Any],
        reference_date: date,
    ) -> list[ContractDiffFinding]:
        """Validate x-sunset, Sunset response header, and notice window on deprecated ops."""
        findings: list[ContractDiffFinding] = []
        dep_policy = self.policy.deprecation_policy
        is_deprecated = bool(cand_op.get("deprecated", False))
        was_deprecated = bool(base_op.get("deprecated", False))

        if not is_deprecated:
            return findings

        sunset_date = _parse_iso_date(cand_op.get("x-sunset"))
        if sunset_date is None:
            findings.append(
                ContractDiffFinding(
                    rule_id="DEP001",
                    severity=BreakingChangeSeverity.WARNING,
                    location=f"{op_loc}.x-sunset",
                    message="Deprecated operation is missing a valid ISO 'x-sunset' date.",
                    old_value=base_op.get("x-sunset"),
                    new_value=cand_op.get("x-sunset"),
                )
            )
        elif not was_deprecated:
            notice_days = (sunset_date - reference_date).days
            if notice_days < dep_policy.min_sunset_notice_days:
                findings.append(
                    ContractDiffFinding(
                        rule_id="DEP002",
                        severity=BreakingChangeSeverity.BREAKING,
                        location=f"{op_loc}.x-sunset",
                        message=(
                            f"Newly deprecated operation provides only {notice_days} day(s) "
                            f"sunset notice; policy requires >= {dep_policy.min_sunset_notice_days} days."
                        ),
                        old_value=None,
                        new_value=sunset_date.isoformat(),
                    )
                )

        if dep_policy.require_sunset_header:
            responses = cand_op.get("responses", {})
            has_sunset_header = any(
                isinstance(resp, Mapping)
                and any(
                    h.lower() == "sunset"
                    for h in (resp.get("headers", {}) or {}).keys()
                )
                for code, resp in responses.items()
                if str(code).startswith("2")
            )
            if not has_sunset_header:
                findings.append(
                    ContractDiffFinding(
                        rule_id="DEP005",
                        severity=BreakingChangeSeverity.WARNING,
                        location=f"{op_loc}.responses.headers.Sunset",
                        message=(
                            "Deprecated operation lacks RFC 8594 'Sunset' header on 2xx response."
                        ),
                        old_value=None,
                        new_value=None,
                    )
                )

        if dep_policy.require_successor_link and not cand_op.get("x-successor-path"):
            findings.append(
                ContractDiffFinding(
                    rule_id="DEP006",
                    severity=BreakingChangeSeverity.WARNING,
                    location=f"{op_loc}.x-successor-path",
                    message="Deprecated operation is missing 'x-successor-path' migration pointer.",
                    old_value=None,
                    new_value=None,
                )
            )

        return findings

    def _collect_parameters(
        self,
        path_item: Mapping[str, Any],
        operation: Mapping[str, Any],
        root_doc: Mapping[str, Any],
    ) -> dict[tuple[str, str], Mapping[str, Any]]:
        """Merge path-level and operation-level parameters keyed by (name, in)."""
        merged: dict[tuple[str, str], Mapping[str, Any]] = {}
        for source in (path_item.get("parameters", []), operation.get("parameters", [])):
            for param in source:
                resolved = (
                    resolve_json_pointer(root_doc, param["$ref"])
                    if isinstance(param, Mapping) and "$ref" in param
                    else param
                )
                if isinstance(resolved, Mapping):
                    key = (str(resolved.get("name", "")), str(resolved.get("in", "")))
                    merged[key] = resolved
        return merged

    def _diff_parameters(
        self,
        *,
        op_loc: str,
        base_params: Mapping[tuple[str, str], Mapping[str, Any]],
        cand_params: Mapping[tuple[str, str], Mapping[str, Any]],
        schema_engine: SchemaCompatibilityEngine,
    ) -> list[ContractDiffFinding]:
        findings: list[ContractDiffFinding] = []
        for key in sorted(base_params):
            name, loc_in = key
            p_loc = f"{op_loc}.parameters.{loc_in}:{name}"
            if key not in cand_params:
                sev = (
                    BreakingChangeSeverity.BREAKING
                    if loc_in == "path"
                    else BreakingChangeSeverity.WARNING
                )
                findings.append(
                    ContractDiffFinding(
                        rule_id="PAR001",
                        severity=sev,
                        location=p_loc,
                        message=f"Removed {loc_in} parameter '{name}'.",
                        old_value=name,
                        new_value=None,
                    )
                )
                continue

            old_p = base_params[key]
            new_p = cand_params[key]
            old_req = bool(old_p.get("required", False))
            new_req = bool(new_p.get("required", False))
            if not old_req and new_req:
                findings.append(
                    ContractDiffFinding(
                        rule_id="PAR002",
                        severity=BreakingChangeSeverity.BREAKING,
                        location=p_loc,
                        message=f"Optional {loc_in} parameter '{name}' became required.",
                        old_value=False,
                        new_value=True,
                    )
                )
            elif old_req and not new_req:
                findings.append(
                    ContractDiffFinding(
                        rule_id="PAR003",
                        severity=BreakingChangeSeverity.NON_BREAKING,
                        location=p_loc,
                        message=f"Required {loc_in} parameter '{name}' became optional.",
                        old_value=True,
                        new_value=False,
                    )
                )

            if isinstance(old_p.get("schema"), Mapping) and isinstance(
                new_p.get("schema"), Mapping
            ):
                findings.extend(
                    schema_engine.diff_schemas(
                        old_p["schema"],
                        new_p["schema"],
                        SchemaPosition.REQUEST,
                        f"{p_loc}.schema",
                    )
                )

        for key in sorted(cand_params):
            if key not in base_params:
                name, loc_in = key
                p_loc = f"{op_loc}.parameters.{loc_in}:{name}"
                is_req = bool(cand_params[key].get("required", False))
                findings.append(
                    ContractDiffFinding(
                        rule_id="PAR004" if is_req else "PAR005",
                        severity=(
                            BreakingChangeSeverity.BREAKING
                            if is_req
                            else BreakingChangeSeverity.NON_BREAKING
                        ),
                        location=p_loc,
                        message=(
                            f"Added {'required' if is_req else 'optional'} "
                            f"{loc_in} parameter '{name}'."
                        ),
                        old_value=None,
                        new_value=name,
                    )
                )
        return findings

    def _diff_request_body(
        self,
        *,
        op_loc: str,
        base_op: Mapping[str, Any],
        cand_op: Mapping[str, Any],
        schema_engine: SchemaCompatibilityEngine,
    ) -> list[ContractDiffFinding]:
        findings: list[ContractDiffFinding] = []
        old_rb = base_op.get("requestBody")
        new_rb = cand_op.get("requestBody")
        if old_rb is None and new_rb is None:
            return findings
        if old_rb is None and isinstance(new_rb, Mapping):
            is_req = bool(new_rb.get("required", False))
            findings.append(
                ContractDiffFinding(
                    rule_id="REQ001",
                    severity=(
                        BreakingChangeSeverity.BREAKING
                        if is_req
                        else BreakingChangeSeverity.NON_BREAKING
                    ),
                    location=f"{op_loc}.requestBody",
                    message=(
                        f"Added {'required' if is_req else 'optional'} requestBody."
                    ),
                    old_value=None,
                    new_value=is_req,
                )
            )
            return findings
        if isinstance(old_rb, Mapping) and new_rb is None:
            findings.append(
                ContractDiffFinding(
                    rule_id="REQ002",
                    severity=BreakingChangeSeverity.WARNING,
                    location=f"{op_loc}.requestBody",
                    message="Removed requestBody from operation.",
                    old_value=True,
                    new_value=None,
                )
            )
            return findings

        assert isinstance(old_rb, Mapping) and isinstance(new_rb, Mapping)
        if not bool(old_rb.get("required", False)) and bool(new_rb.get("required", False)):
            findings.append(
                ContractDiffFinding(
                    rule_id="REQ003",
                    severity=BreakingChangeSeverity.BREAKING,
                    location=f"{op_loc}.requestBody.required",
                    message="Optional requestBody became required.",
                    old_value=False,
                    new_value=True,
                )
            )

        old_content = old_rb.get("content", {})
        new_content = new_rb.get("content", {})
        for media_type in sorted(old_content):
            mt_loc = f"{op_loc}.requestBody.{media_type}"
            if media_type not in new_content:
                findings.append(
                    ContractDiffFinding(
                        rule_id="REQ004",
                        severity=BreakingChangeSeverity.BREAKING,
                        location=mt_loc,
                        message=f"Removed request media type '{media_type}'.",
                        old_value=media_type,
                        new_value=None,
                    )
                )
                continue
            old_schema = old_content[media_type].get("schema")
            new_schema = new_content[media_type].get("schema")
            if isinstance(old_schema, Mapping) and isinstance(new_schema, Mapping):
                findings.extend(
                    schema_engine.diff_schemas(
                        old_schema,
                        new_schema,
                        SchemaPosition.REQUEST,
                        f"{mt_loc}.schema",
                    )
                )

        for media_type in sorted(new_content):
            if media_type not in old_content:
                findings.append(
                    ContractDiffFinding(
                        rule_id="REQ005",
                        severity=BreakingChangeSeverity.NON_BREAKING,
                        location=f"{op_loc}.requestBody.{media_type}",
                        message=f"Added request media type '{media_type}'.",
                        old_value=None,
                        new_value=media_type,
                    )
                )
        return findings

    def _diff_responses(
        self,
        *,
        op_loc: str,
        base_op: Mapping[str, Any],
        cand_op: Mapping[str, Any],
        schema_engine: SchemaCompatibilityEngine,
    ) -> list[ContractDiffFinding]:
        findings: list[ContractDiffFinding] = []
        old_resps = base_op.get("responses", {})
        new_resps = cand_op.get("responses", {})

        for status_code in sorted(old_resps):
            resp_loc = f"{op_loc}.responses.{status_code}"
            if status_code not in new_resps:
                sev = (
                    BreakingChangeSeverity.BREAKING
                    if str(status_code).startswith("2")
                    else BreakingChangeSeverity.WARNING
                )
                findings.append(
                    ContractDiffFinding(
                        rule_id="RES001",
                        severity=sev,
                        location=resp_loc,
                        message=f"Removed response status code '{status_code}'.",
                        old_value=status_code,
                        new_value=None,
                    )
                )
                continue

            old_resp = old_resps[status_code]
            new_resp = new_resps[status_code]

            # Required response headers check
            old_headers = old_resp.get("headers", {}) or {}
            new_headers = new_resp.get("headers", {}) or {}
            new_headers_lower = {k.lower() for k in new_headers}
            for header_name, header_spec in sorted(old_headers.items()):
                if header_name.lower() not in new_headers_lower:
                    is_req = isinstance(header_spec, Mapping) and bool(
                        header_spec.get("required", False)
                    )
                    findings.append(
                        ContractDiffFinding(
                            rule_id="RES002",
                            severity=(
                                BreakingChangeSeverity.BREAKING
                                if is_req
                                else BreakingChangeSeverity.WARNING
                            ),
                            location=f"{resp_loc}.headers.{header_name}",
                            message=f"Removed response header '{header_name}'.",
                            old_value=header_name,
                            new_value=None,
                        )
                    )

            old_content = old_resp.get("content", {}) or {}
            new_content = new_resp.get("content", {}) or {}
            for media_type in sorted(old_content):
                mt_loc = f"{resp_loc}.{media_type}"
                if media_type not in new_content:
                    findings.append(
                        ContractDiffFinding(
                            rule_id="RES003",
                            severity=BreakingChangeSeverity.BREAKING,
                            location=mt_loc,
                            message=f"Removed response media type '{media_type}'.",
                            old_value=media_type,
                            new_value=None,
                        )
                    )
                    continue
                old_schema = old_content[media_type].get("schema")
                new_schema = new_content[media_type].get("schema")
                if isinstance(old_schema, Mapping) and isinstance(new_schema, Mapping):
                    findings.extend(
                        schema_engine.diff_schemas(
                            old_schema,
                            new_schema,
                            SchemaPosition.RESPONSE,
                            f"{mt_loc}.schema",
                        )
                    )

        return findings
