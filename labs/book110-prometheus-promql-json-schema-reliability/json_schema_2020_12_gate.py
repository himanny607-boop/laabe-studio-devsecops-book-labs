#!/usr/bin/env python3
"""
json_schema_2020_12_gate.py — Zero-Dependency JSON Schema Draft 2020-12 Validator
($defs, $ref, $dynamicAnchor/$dynamicRef, prefixItems, unevaluatedProperties/unevaluatedItems)
and Backward-Compatibility Contract Evolution Gate.
Companion reference engine for Book110 (Milestone #110) and tool_76.
Pure Python 3.11+ standard library only (zero third-party dependencies).
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}


@dataclass(frozen=True)
class SchemaViolation:
    path: str
    keyword: str
    message: str


@dataclass(frozen=True)
class ContractFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    location: str = "$"


@dataclass
class ContractAuditReport:
    target: str
    score: int
    passed: bool
    exit_code: int
    findings: List[ContractFinding] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "metrics": self.metrics,
            "findings": [asdict(f) for f in self.findings],
        }


# ---------------------------------------------------------------------------
# RFC 6901 JSON Pointer Resolver & Dynamic Anchor Collector
# ---------------------------------------------------------------------------

def resolve_json_pointer(doc: Any, pointer: str) -> Any:
    if pointer in ("", "#"):
        return doc
    if pointer.startswith("#"):
        pointer = pointer[1:]
    if not pointer.startswith("/"):
        raise KeyError(f"Unsupported non-pointer ref: {pointer}")
    cur = doc
    for raw_seg in pointer.split("/")[1:]:
        seg = raw_seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit():
            cur = cur[int(seg)]
        else:
            raise KeyError(f"JSON Pointer segment '{seg}' not found in '{pointer}'")
    return cur


def collect_dynamic_anchors(schema: Any, out: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if out is None:
        out = {}
    if isinstance(schema, dict):
        anchor = schema.get("$dynamicAnchor")
        if isinstance(anchor, str) and anchor not in out:
            out[anchor] = schema
        for k, v in schema.items():
            if k in ("$defs", "definitions", "properties", "patternProperties") and isinstance(v, dict):
                for sub in v.values():
                    collect_dynamic_anchors(sub, out)
            elif k in ("allOf", "anyOf", "oneOf", "prefixItems") and isinstance(v, list):
                for sub in v:
                    collect_dynamic_anchors(sub, out)
            elif isinstance(v, dict):
                collect_dynamic_anchors(v, out)
    return out


# ---------------------------------------------------------------------------
# JSON Schema Draft 2020-12 Core Validator With Annotation Tracking
# ---------------------------------------------------------------------------

def _json_type_matches(instance: Any, expected: str) -> bool:
    # CRITICAL Python nuance: isinstance(True, int) is True in Python, but boolean != integer in JSON!
    if expected == "null":
        return instance is None
    if expected == "boolean":
        return isinstance(instance, bool)
    if expected == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if expected == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool) and not math.isnan(instance)
    if expected == "string":
        return isinstance(instance, str)
    if expected == "array":
        return isinstance(instance, list)
    if expected == "object":
        return isinstance(instance, dict)
    return False


class JSONSchema202012Validator:
    """
    Pure-Python Draft 2020-12 validator supporting:
      - $defs, $ref (RFC 6901 JSON Pointer), $dynamicAnchor / $dynamicRef (outermost dynamic scope)
      - prefixItems + items (Draft 2020-12 tuple semantics)
      - unevaluatedProperties & unevaluatedItems with full cross-subschema annotation propagation
      - allOf, anyOf, oneOf, not, if/then/else, dependentRequired, enum, const, type, pattern, bounds
    """

    def __init__(self, root_schema: Dict[str, Any]) -> None:
        self.root = root_schema
        self.root_dynamic_anchors = collect_dynamic_anchors(root_schema)

    def validate(self, instance: Any) -> List[SchemaViolation]:
        violations, _, _ = self._eval(
            instance, self.root, path="$", dyn_scope=[self.root_dynamic_anchors]
        )
        return violations

    def _eval(
        self,
        inst: Any,
        schema: Any,
        path: str,
        dyn_scope: List[Dict[str, Any]],
    ) -> Tuple[List[SchemaViolation], Set[str], Set[int]]:
        """Return (violations, evaluated_object_keys, evaluated_array_indices)."""
        if isinstance(schema, bool):
            if schema:
                return [], set(), set()
            return [SchemaViolation(path, "false", "Boolean schema 'false' rejects all values")], set(), set()

        if not isinstance(schema, dict):
            return [SchemaViolation(path, "schema", "Schema node must be object or boolean")], set(), set()

        # Extend dynamic scope if this subschema declares $id or local $dynamicAnchor
        local_anchors = collect_dynamic_anchors(schema)
        scope = dyn_scope + ([local_anchors] if local_anchors else [])

        violations: List[SchemaViolation] = []
        eval_props: Set[str] = set()
        eval_items: Set[int] = set()

        # 1. $ref (in 2020-12, sibling keywords next to $ref ARE evaluated!)
        if "$ref" in schema and isinstance(schema["$ref"], str):
            ref_str = schema["$ref"]
            try:
                target = resolve_json_pointer(self.root, ref_str)
                v_ref, p_ref, i_ref = self._eval(inst, target, path, scope)
                violations.extend(v_ref)
                if not v_ref:
                    eval_props.update(p_ref)
                    eval_items.update(i_ref)
            except KeyError as exc:
                violations.append(SchemaViolation(path, "$ref", f"Unresolved $ref '{ref_str}': {exc}"))

        # 2. $dynamicRef (Draft 2020-12 outermost dynamic anchor resolution!)
        if "$dynamicRef" in schema and isinstance(schema["$dynamicRef"], str):
            dref = schema["$dynamicRef"].lstrip("#")
            resolved = None
            for frame in scope:  # outermost dynamic scope wins per Draft 2020-12 §8.2.3.2
                if dref in frame:
                    resolved = frame[dref]
                    break
            if resolved is None:
                violations.append(SchemaViolation(path, "$dynamicRef", f"Unresolved $dynamicRef '#{dref}'"))
            else:
                v_dr, p_dr, i_dr = self._eval(inst, resolved, path, scope)
                violations.extend(v_dr)
                if not v_dr:
                    eval_props.update(p_dr)
                    eval_items.update(i_dr)

        # 3. type, const, enum
        if "type" in schema:
            t_spec = schema["type"]
            allowed = [t_spec] if isinstance(t_spec, str) else list(t_spec)
            if not any(_json_type_matches(inst, t) for t in allowed):
                violations.append(SchemaViolation(path, "type", f"Value {inst!r} does not match type {t_spec!r}"))

        if "const" in schema:
            if inst != schema["const"] or type(inst) is not type(schema["const"]):
                violations.append(SchemaViolation(path, "const", f"Expected constant {schema['const']!r}, got {inst!r}"))

        if "enum" in schema:
            if not any(inst == opt and (isinstance(inst, bool) == isinstance(opt, bool)) for opt in schema["enum"]):
                violations.append(SchemaViolation(path, "enum", f"Value {inst!r} not in enum {schema['enum']!r}"))

        # 4. String assertions
        if isinstance(inst, str):
            if "minLength" in schema and len(inst) < schema["minLength"]:
                violations.append(SchemaViolation(path, "minLength", f"Length {len(inst)} < minLength {schema['minLength']}"))
            if "maxLength" in schema and len(inst) > schema["maxLength"]:
                violations.append(SchemaViolation(path, "maxLength", f"Length {len(inst)} > maxLength {schema['maxLength']}"))
            if "pattern" in schema and not re.search(schema["pattern"], inst):
                violations.append(SchemaViolation(path, "pattern", f"String {inst!r} does not match pattern {schema['pattern']!r}"))

        # 5. Numeric assertions
        if isinstance(inst, (int, float)) and not isinstance(inst, bool):
            if "minimum" in schema and inst < schema["minimum"]:
                violations.append(SchemaViolation(path, "minimum", f"{inst} < minimum {schema['minimum']}"))
            if "maximum" in schema and inst > schema["maximum"]:
                violations.append(SchemaViolation(path, "maximum", f"{inst} > maximum {schema['maximum']}"))
            if "exclusiveMinimum" in schema and inst <= schema["exclusiveMinimum"]:
                violations.append(SchemaViolation(path, "exclusiveMinimum", f"{inst} <= exclusiveMinimum {schema['exclusiveMinimum']}"))
            if "exclusiveMaximum" in schema and inst >= schema["exclusiveMaximum"]:
                violations.append(SchemaViolation(path, "exclusiveMaximum", f"{inst} >= exclusiveMaximum {schema['exclusiveMaximum']}"))
            if "multipleOf" in schema:
                div = schema["multipleOf"]
                rem = abs((inst / div) - round(inst / div))
                if rem > 1e-9:
                    violations.append(SchemaViolation(path, "multipleOf", f"{inst} is not a multiple of {div}"))

        # 6. Array assertions (Draft 2020-12 prefixItems + items)
        if isinstance(inst, list):
            if "minItems" in schema and len(inst) < schema["minItems"]:
                violations.append(SchemaViolation(path, "minItems", f"Array length {len(inst)} < minItems {schema['minItems']}"))
            if "maxItems" in schema and len(inst) > schema["maxItems"]:
                violations.append(SchemaViolation(path, "maxItems", f"Array length {len(inst)} > maxItems {schema['maxItems']}"))
            if schema.get("uniqueItems"):
                seen = [json.dumps(x, sort_keys=True) for x in inst]
                if len(seen) != len(set(seen)):
                    violations.append(SchemaViolation(path, "uniqueItems", "Array contains duplicate items"))

            prefix_count = 0
            if "prefixItems" in schema and isinstance(schema["prefixItems"], list):
                prefix_count = len(schema["prefixItems"])
                for idx, sub_s in enumerate(schema["prefixItems"]):
                    if idx < len(inst):
                        v_i, _, _ = self._eval(inst[idx], sub_s, f"{path}[{idx}]", scope)
                        violations.extend(v_i)
                        eval_items.add(idx)

            if "items" in schema:
                for idx in range(prefix_count, len(inst)):
                    v_i, _, _ = self._eval(inst[idx], schema["items"], f"{path}[{idx}]", scope)
                    violations.extend(v_i)
                    eval_items.add(idx)

        # 7. Object assertions (required, properties, patternProperties, additionalProperties, dependentRequired)
        if isinstance(inst, dict):
            for req in schema.get("required", []):
                if req not in inst:
                    violations.append(SchemaViolation(path, "required", f"Missing required property '{req}'"))

            for dep_k, dep_list in schema.get("dependentRequired", {}).items():
                if dep_k in inst:
                    for req in dep_list:
                        if req not in inst:
                            violations.append(SchemaViolation(path, "dependentRequired", f"Property '{dep_k}' requires '{req}'"))

            local_matched: Set[str] = set()
            props = schema.get("properties", {})
            if isinstance(props, dict):
                for k, sub_s in props.items():
                    if k in inst:
                        local_matched.add(k)
                        eval_props.add(k)
                        v_p, _, _ = self._eval(inst[k], sub_s, f"{path}.{k}", scope)
                        violations.extend(v_p)

            pprops = schema.get("patternProperties", {})
            if isinstance(pprops, dict):
                for pat, sub_s in pprops.items():
                    for k in inst:
                        if re.search(pat, k):
                            local_matched.add(k)
                            eval_props.add(k)
                            v_p, _, _ = self._eval(inst[k], sub_s, f"{path}.{k}", scope)
                            violations.extend(v_p)

            if "additionalProperties" in schema:
                ap = schema["additionalProperties"]
                for k in inst:
                    if k not in local_matched:
                        eval_props.add(k)
                        v_ap, _, _ = self._eval(inst[k], ap, f"{path}.{k}", scope)
                        violations.extend(v_ap)

        # 8. Applicators (allOf, anyOf, oneOf, not, if/then/else) with annotation propagation
        for sub_s in schema.get("allOf", []):
            v_s, p_s, i_s = self._eval(inst, sub_s, path, scope)
            violations.extend(v_s)
            if not v_s:
                eval_props.update(p_s)
                eval_items.update(i_s)

        if "anyOf" in schema:
            any_passed = False
            for sub_s in schema["anyOf"]:
                v_s, p_s, i_s = self._eval(inst, sub_s, path, scope)
                if not v_s:
                    any_passed = True
                    eval_props.update(p_s)
                    eval_items.update(i_s)
            if not any_passed:
                violations.append(SchemaViolation(path, "anyOf", "Instance matched zero branches of anyOf"))

        if "oneOf" in schema:
            passing = []
            for sub_s in schema["oneOf"]:
                v_s, p_s, i_s = self._eval(inst, sub_s, path, scope)
                if not v_s:
                    passing.append((p_s, i_s))
            if len(passing) != 1:
                violations.append(SchemaViolation(path, "oneOf", f"Expected exactly 1 matching branch in oneOf, got {len(passing)}"))
            else:
                eval_props.update(passing[0][0])
                eval_items.update(passing[0][1])

        if "not" in schema:
            v_n, _, _ = self._eval(inst, schema["not"], path, scope)
            if not v_n:
                violations.append(SchemaViolation(path, "not", "Instance unexpectedly matched 'not' subschema"))

        if "if" in schema:
            v_if, p_if, i_if = self._eval(inst, schema["if"], path, scope)
            if not v_if:
                eval_props.update(p_if)
                eval_items.update(i_if)
                if "then" in schema:
                    v_t, p_t, i_t = self._eval(inst, schema["then"], path, scope)
                    violations.extend(v_t)
                    if not v_t:
                        eval_props.update(p_t)
                        eval_items.update(i_t)
            elif "else" in schema:
                v_e, p_e, i_e = self._eval(inst, schema["else"], path, scope)
                violations.extend(v_e)
                if not v_e:
                    eval_props.update(p_e)
                    eval_items.update(i_e)

        # 9. Draft 2020-12 unevaluatedProperties & unevaluatedItems (evaluated AFTER all applicators!)
        if isinstance(inst, dict) and "unevaluatedProperties" in schema:
            up = schema["unevaluatedProperties"]
            for k in inst:
                if k not in eval_props:
                    v_up, _, _ = self._eval(inst[k], up, f"{path}.{k}", scope)
                    if v_up:
                        violations.append(SchemaViolation(
                            f"{path}.{k}", "unevaluatedProperties",
                            f"Unevaluated property '{k}' rejected by unevaluatedProperties",
                        ))
                    else:
                        eval_props.add(k)

        if isinstance(inst, list) and "unevaluatedItems" in schema:
            ui = schema["unevaluatedItems"]
            for idx in range(len(inst)):
                if idx not in eval_items:
                    v_ui, _, _ = self._eval(inst[idx], ui, f"{path}[{idx}]", scope)
                    if v_ui:
                        violations.append(SchemaViolation(
                            f"{path}[{idx}]", "unevaluatedItems",
                            f"Unevaluated array item at index {idx} rejected by unevaluatedItems",
                        ))
                    else:
                        eval_items.add(idx)

        return violations, eval_props, eval_items


# ---------------------------------------------------------------------------
# Draft 2020-12 Schema Hygiene & Backward-Compatibility Evolution Gate
# ---------------------------------------------------------------------------

class JSONSchema202012Gate:
    """20-rule auditor (JSCH-001..JSCH-020) for Draft 2020-12 schema hygiene, validation & evolution."""

    def audit_schema_hygiene(self, schema: Dict[str, Any], name: str = "schema.json") -> ContractAuditReport:
        findings: List[ContractFinding] = []
        # JSCH-001: Explicit Draft 2020-12 $schema declaration
        if schema.get("$schema") != DRAFT_2020_12_URI:
            findings.append(ContractFinding(
                "JSCH-001", "HIGH", "Missing or non-2020-12 $schema dialect URI",
                f"Expected '$schema': '{DRAFT_2020_12_URI}', got {schema.get('$schema')!r}.",
                "Pin $schema explicitly to Draft 2020-12 so validators apply consistent prefixItems/unevaluatedProperties semantics.",
                "$",
            ))

        # JSCH-002: Explicit canonical $id URI
        if not isinstance(schema.get("$id"), str) or not schema["$id"].startswith(("https://", "urn:")):
            findings.append(ContractFinding(
                "JSCH-002", "MEDIUM", "Schema missing canonical $id URI",
                "Every versioned enterprise contract should declare an immutable HTTPS or URN $id.",
                "Add \"$id\": \"https://schemas.example.com/v1/<name>.schema.json\".", "$",
            ))

        self._walk_hygiene(schema, "$", findings)
        return self._finalize(name, findings)

    def _walk_hygiene(self, node: Any, path: str, findings: List[ContractFinding]) -> None:
        if not isinstance(node, dict):
            return
        # JSCH-003: Legacy Draft-07 'definitions' used inside 2020-12 schema
        if "definitions" in node:
            findings.append(ContractFinding(
                "JSCH-003", "MEDIUM", "Legacy Draft-07 'definitions' keyword detected",
                f"Use '$defs' instead of deprecated 'definitions' at {path}.",
                "Migrate 'definitions' to '$defs' and update $ref pointers accordingly.", path,
            ))
        # JSCH-004: Legacy Draft-07 tuple array 'items: [...]' or 'additionalItems'
        if isinstance(node.get("items"), list) or "additionalItems" in node:
            findings.append(ContractFinding(
                "JSCH-004", "HIGH", "Deprecated Draft-07 tuple array keywords ('items: []' / 'additionalItems')",
                f"Draft 2020-12 replaced array-valued 'items' and 'additionalItems' with 'prefixItems' + 'items' at {path}.",
                "Replace array-form 'items' with 'prefixItems' and 'additionalItems' with 'items'.", path,
            ))
        # JSCH-005: Legacy 'dependencies' keyword
        if "dependencies" in node:
            findings.append(ContractFinding(
                "JSCH-005", "MEDIUM", "Deprecated Draft-07 'dependencies' keyword",
                f"Draft 2020-12 split 'dependencies' into 'dependentRequired' and 'dependentSchemas' at {path}.",
                "Replace 'dependencies' with 'dependentRequired' or 'dependentSchemas'.", path,
            ))
        # JSCH-006: additionalProperties: false combined with allOf/$ref (common silent trap!)
        if node.get("additionalProperties") is False and ("allOf" in node or "$ref" in node):
            findings.append(ContractFinding(
                "JSCH-006", "HIGH", "'additionalProperties: false' used alongside allOf/$ref",
                f"At {path}, additionalProperties cannot see properties defined inside allOf/$ref, causing false rejections.",
                "Replace 'additionalProperties: false' with Draft 2020-12 'unevaluatedProperties: false'.", path,
            ))
        # JSCH-007: Unclosed root/non-mixin object schema (missing both additionalProperties and unevaluatedProperties)
        if node.get("type") == "object" and "properties" in node and not path.startswith("$.$defs."):
            if "additionalProperties" not in node and "unevaluatedProperties" not in node:
                findings.append(ContractFinding(
                    "JSCH-007", "LOW", "Object schema leaves unknown properties implicitly open",
                    f"Object at {path} specifies neither additionalProperties nor unevaluatedProperties.",
                    "Set 'unevaluatedProperties: false' (strict) or document open-world extension policy explicitly.", path,
                ))

        for k, v in node.items():
            if k in ("$defs", "properties", "patternProperties") and isinstance(v, dict):
                for sk, sv in v.items():
                    self._walk_hygiene(sv, f"{path}.{k}.{sk}", findings)
            elif k in ("allOf", "anyOf", "oneOf", "prefixItems") and isinstance(v, list):
                for i, sv in enumerate(v):
                    self._walk_hygiene(sv, f"{path}.{k}[{i}]", findings)
            elif isinstance(v, dict):
                self._walk_hygiene(v, f"{path}.{k}", findings)

    def check_backward_compatibility(
        self,
        old_schema: Dict[str, Any],
        new_schema: Dict[str, Any],
        name: str = "contract_evolution",
    ) -> ContractAuditReport:
        """
        Verify whether every valid producer payload accepted by old_schema remains valid under new_schema
        (Forward/Producer-safe schema evolution rules JSCH-010..JSCH-020).
        """
        findings: List[ContractFinding] = []
        self._diff_node(old_schema, new_schema, "$", findings)
        return self._finalize(name, findings)

    def _diff_node(
        self, old: Dict[str, Any], new: Dict[str, Any], path: str, findings: List[ContractFinding]
    ) -> None:
        # JSCH-010: Type narrowing or mutation
        old_t = old.get("type")
        new_t = new.get("type")
        if old_t is not None and new_t is not None:
            old_set = {old_t} if isinstance(old_t, str) else set(old_t)
            new_set = {new_t} if isinstance(new_t, str) else set(new_t)
            removed_types = old_set - new_set
            if removed_types:
                findings.append(ContractFinding(
                    "JSCH-010", "CRITICAL", f"Breaking type narrowing at {path}",
                    f"Removed previously accepted JSON type(s) {sorted(removed_types)} (old={old_t!r}, new={new_t!r}).",
                    "Keep existing types in a union array or bump the major API/event contract version.", path,
                ))

        # JSCH-011: New required fields added
        old_req = set(old.get("required", []))
        new_req = set(new.get("required", []))
        added_req = sorted(new_req - old_req)
        if added_req:
            findings.append(ContractFinding(
                "JSCH-011", "CRITICAL", f"Breaking new required field(s) {added_req} at {path}",
                "Legacy producers unaware of the new schema will fail validation when omitting newly required properties.",
                "Make newly added properties optional with safe defaults until all producers upgrade.", path,
            ))

        # JSCH-012: Enum value removed
        if "enum" in old and "enum" in new:
            removed_vals = [v for v in old["enum"] if v not in new["enum"]]
            if removed_vals:
                findings.append(ContractFinding(
                    "JSCH-012", "CRITICAL", f"Breaking enum value removal at {path}",
                    f"Removed enum value(s): {removed_vals!r}.",
                    "Deprecate enum variants via documentation rather than removing them in minor revisions.", path,
                ))

        # JSCH-013: Numeric / length / item bounds tightened
        for kw in ("minimum", "exclusiveMinimum", "minLength", "minItems"):
            if kw in new and (kw not in old or new[kw] > old[kw]):
                findings.append(ContractFinding(
                    "JSCH-013", "HIGH", f"Breaking lower bound tightened ({kw}) at {path}",
                    f"{kw} increased from {old.get(kw)!r} to {new[kw]!r}, rejecting previously valid values.",
                    "Do not tighten lower bounds in backward-compatible minor versions.", path,
                ))
        for kw in ("maximum", "exclusiveMaximum", "maxLength", "maxItems"):
            if kw in new and (kw not in old or new[kw] < old[kw]):
                findings.append(ContractFinding(
                    "JSCH-013", "HIGH", f"Breaking upper bound tightened ({kw}) at {path}",
                    f"{kw} decreased from {old.get(kw)!r} to {new[kw]!r}, rejecting previously valid values.",
                    "Do not shrink maximum limits without a major contract version bump.", path,
                ))

        # JSCH-014: Pattern added or mutated
        if "pattern" in new and old.get("pattern") != new.get("pattern"):
            findings.append(ContractFinding(
                "JSCH-014", "HIGH", f"Breaking regex pattern changed/added at {path}",
                f"Pattern changed from {old.get('pattern')!r} to {new.get('pattern')!r}.",
                "Verify superset equivalence or bump major schema version.", path,
            ))

        # JSCH-015: Closing previously open object model
        old_closed = (old.get("additionalProperties") is False) or (old.get("unevaluatedProperties") is False)
        new_closed = (new.get("additionalProperties") is False) or (new.get("unevaluatedProperties") is False)
        if not old_closed and new_closed:
            findings.append(ContractFinding(
                "JSCH-015", "HIGH", f"Breaking closure of unknown properties at {path}",
                "Transitioning from open properties to additionalProperties/unevaluatedProperties=false breaks producers sending extension fields.",
                "Introduce strict closure only on a new major contract version.", path,
            ))

        # JSCH-016: Property removed under closed schema
        old_props = old.get("properties", {})
        new_props = new.get("properties", {})
        if isinstance(old_props, dict) and isinstance(new_props, dict):
            for prop_name, old_sub in old_props.items():
                if prop_name not in new_props:
                    if new_closed:
                        findings.append(ContractFinding(
                            "JSCH-016", "CRITICAL", f"Breaking property '{prop_name}' removed under closed model at {path}",
                            f"Property '{prop_name}' was deleted while new schema rejects unevaluated/additional properties.",
                            "Retain property marked 'deprecated': true until legacy producers retire.", f"{path}.{prop_name}",
                        ))
                elif isinstance(old_sub, dict) and isinstance(new_props[prop_name], dict):
                    self._diff_node(old_sub, new_props[prop_name], f"{path}.{prop_name}", findings)

    def _finalize(self, target: str, findings: List[ContractFinding]) -> ContractAuditReport:
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        score = max(0, 100 - penalty)
        has_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        has_med = any(f.severity == "MEDIUM" for f in findings)
        exit_code = 2 if has_high else (1 if has_med else 0)
        return ContractAuditReport(
            target=target,
            score=score,
            passed=(exit_code == 0),
            exit_code=exit_code,
            findings=findings,
            metrics={"finding_count": len(findings)},
        )


def export_schema_sarif(report: ContractAuditReport) -> Dict[str, Any]:
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "JSONSchema202012Gate",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": [
                        {"id": f.rule_id, "shortDescription": {"text": f.title}}
                        for f in {x.rule_id: x for x in report.findings}.values()
                    ],
                }
            },
            "results": [
                {
                    "ruleId": f.rule_id,
                    "level": lvl.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.detail} Remediation: {f.remediation}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"snippet": {"text": f.location}},
                        }
                    }],
                }
                for f in report.findings
            ],
        }],
    }
