#!/usr/bin/env python3
"""OpenAPI 3.1 Contract Governance & Offline Semantic Diff Engine.

Zero-dependency Python 3.11+ implementation providing:
- Built-in JSON and lightweight indentation-based YAML parsing
- RFC 6901 JSON Pointer resolution with cycle-safe $ref dereferencing
- OpenAPI 3.1 / JSON Schema 2020-12 normalization (including nullable/type arrays)
- 24-rule breaking-change and API governance taxonomy (OAPI-001 through OAPI-024)
- Automated Semantic Versioning (SemVer) bump recommendation
- JSON, Markdown PR summary, and SARIF 2.1.0 report emitters
- Deterministic CI/CD gate CLI with strict exit codes
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "RULE_CATALOG",
    "Finding",
    "DiffReport",
    "SimpleYamlParser",
    "JsonPointerResolver",
    "OpenAPIContractDiffEngine",
    "parse_openapi_text",
    "load_openapi_document",
    "compute_semver_recommendation",
    "render_json_report",
    "render_markdown_pr_summary",
    "render_sarif_2_1_0",
    "main",
]

HTTP_METHODS: tuple[str, ...] = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)

RULE_CATALOG: dict[str, dict[str, str]] = {
    "OAPI-001": {
        "name": "PathRemoved",
        "severity": "BREAKING",
        "category": "endpoint",
        "summary": "An existing API path template was removed.",
    },
    "OAPI-002": {
        "name": "OperationMethodRemoved",
        "severity": "BREAKING",
        "category": "endpoint",
        "summary": "An HTTP method was removed from an existing API path.",
    },
    "OAPI-003": {
        "name": "RequiredRequestParameterAdded",
        "severity": "BREAKING",
        "category": "request-parameter",
        "summary": "A new required request parameter was introduced.",
    },
    "OAPI-004": {
        "name": "OptionalRequestParameterBecameRequired",
        "severity": "BREAKING",
        "category": "request-parameter",
        "summary": "An existing optional request parameter was changed to required.",
    },
    "OAPI-005": {
        "name": "RequestParameterRemovedOrRelocated",
        "severity": "BREAKING",
        "category": "request-parameter",
        "summary": "A request parameter was removed or moved to another location (in).",
    },
    "OAPI-006": {
        "name": "RequestBodyBecameRequired",
        "severity": "BREAKING",
        "category": "request-body",
        "summary": "An operation request body became required where previously optional.",
    },
    "OAPI-007": {
        "name": "RequestMediaTypeRemoved",
        "severity": "BREAKING",
        "category": "request-body",
        "summary": "A previously accepted request Content-Type media type was removed.",
    },
    "OAPI-008": {
        "name": "RequiredRequestPropertyAdded",
        "severity": "BREAKING",
        "category": "request-schema",
        "summary": "A required property was added or promoted in a request schema.",
    },
    "OAPI-009": {
        "name": "RequestSchemaTypeNarrowed",
        "severity": "BREAKING",
        "category": "request-schema",
        "summary": "A request schema type set was narrowed or changed incompatibly.",
    },
    "OAPI-010": {
        "name": "RequestEnumValueRemoved",
        "severity": "BREAKING",
        "category": "request-schema",
        "summary": "One or more allowed enum values were removed from a request schema.",
    },
    "OAPI-011": {
        "name": "RequestConstraintTightened",
        "severity": "BREAKING",
        "category": "request-schema",
        "summary": "A request validation constraint (bounds, length, pattern, additionalProperties) was tightened.",
    },
    "OAPI-012": {
        "name": "ResponseStatusCodeRemoved",
        "severity": "BREAKING",
        "category": "response",
        "summary": "A documented HTTP response status code was removed from an operation.",
    },
    "OAPI-013": {
        "name": "ResponseMediaTypeRemoved",
        "severity": "BREAKING",
        "category": "response",
        "summary": "A documented response Content-Type media type was removed.",
    },
    "OAPI-014": {
        "name": "ResponsePropertyRemovedOrWeakened",
        "severity": "BREAKING",
        "category": "response-schema",
        "summary": "A response property was removed or demoted from required to optional.",
    },
    "OAPI-015": {
        "name": "ResponseSchemaTypeWidenedOrChanged",
        "severity": "BREAKING",
        "category": "response-schema",
        "summary": "A response schema type set was widened or incompatibly changed.",
    },
    "OAPI-016": {
        "name": "ResponseEnumValueAdded",
        "severity": "BREAKING",
        "category": "response-schema",
        "summary": "A new enum value was added to a response schema, risking strict client deserialization failures.",
    },
    "OAPI-017": {
        "name": "PathTemplateParameterRenamed",
        "severity": "BREAKING",
        "category": "endpoint",
        "summary": "A path template variable name changed while keeping the same route structure.",
    },
    "OAPI-018": {
        "name": "SecurityRequirementsTightened",
        "severity": "BREAKING",
        "category": "security",
        "summary": "Authentication schemes or required OAuth2 scopes became stricter.",
    },
    "OAPI-019": {
        "name": "NullabilityContractViolation",
        "severity": "BREAKING",
        "category": "schema-nullability",
        "summary": "Nullability semantics (OpenAPI 3.1 type array null or legacy nullable) broke variance rules.",
    },
    "OAPI-020": {
        "name": "DeprecationMissingValidSunset",
        "severity": "WARNING",
        "category": "governance",
        "summary": "Deprecated operation or schema lacks a valid ISO-8601 x-sunset date policy.",
    },
    "OAPI-021": {
        "name": "InvalidOrExpiredSunsetPolicy",
        "severity": "WARNING",
        "category": "governance",
        "summary": "An x-sunset header date is malformed, expired, or removed without deprecation grace period.",
    },
    "OAPI-022": {
        "name": "CompositionUnionVarianceBroken",
        "severity": "BREAKING",
        "category": "schema-composition",
        "summary": "oneOf/anyOf union variants broke contravariant request or covariant response compatibility.",
    },
    "OAPI-023": {
        "name": "AdditiveBackwardCompatibleChange",
        "severity": "NON_BREAKING",
        "category": "evolution",
        "summary": "A backward-compatible additive capability (endpoint, optional input, or response field) was added.",
    },
    "OAPI-024": {
        "name": "MetadataOrDocumentationPatch",
        "severity": "INFO",
        "category": "metadata",
        "summary": "Non-functional contract metadata, description, or example update.",
    },
}


@dataclass(slots=True)
class Finding:
    """Single contract diff finding emitted by the governance engine."""

    rule_id: str
    severity: str
    category: str
    location: str
    message: str
    old_value: Any = None
    new_value: Any = None
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DiffReport:
    """Structured output of comparing two OpenAPI contract revisions."""

    base_title: str
    base_version: str
    target_title: str
    target_version: str
    openapi_version_base: str
    openapi_version_target: str
    findings: list[Finding] = field(default_factory=list)
    breaking_count: int = 0
    warning_count: int = 0
    non_breaking_count: int = 0
    info_count: int = 0
    semver_bump: str = "NONE"
    recommended_version: str = ""
    circular_refs_detected: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_title": self.base_title,
            "base_version": self.base_version,
            "target_title": self.target_title,
            "target_version": self.target_version,
            "openapi_version_base": self.openapi_version_base,
            "openapi_version_target": self.openapi_version_target,
            "summary": {
                "breaking": self.breaking_count,
                "warnings": self.warning_count,
                "non_breaking": self.non_breaking_count,
                "info": self.info_count,
                "semver_bump": self.semver_bump,
                "recommended_version": self.recommended_version,
                "circular_refs_detected": self.circular_refs_detected,
            },
            "findings": [item.to_dict() for item in self.findings],
        }


class SimpleYamlParser:
    """Lightweight zero-dependency YAML subset parser tailored for OpenAPI specs.

    Supports nested mappings, block sequences, sequence-of-mappings, flow lists/dicts,
    single/double quoted scalars, block scalars (| and >), booleans, nulls, numbers,
    and inline comments outside quoted strings.
    """

    def __init__(self, text: str) -> None:
        self.lines: list[tuple[int, str]] = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
                continue
            leading_ws = len(raw_line) - len(raw_line.lstrip(" \t"))
            if "\t" in raw_line[:leading_ws]:
                raise ValueError("Tabs are not permitted for YAML indentation.")
            indent = leading_ws
            self.lines.append((indent, raw_line[indent:]))
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return {}
        return self._parse_block(self.lines[0][0])

    @staticmethod
    def _strip_inline_comment(text: str) -> str:
        in_single = False
        in_double = False
        escaped = False
        for idx, ch in enumerate(text):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                if idx == 0 or text[idx - 1].isspace():
                    return text[:idx].rstrip()
        return text.rstrip()

    @staticmethod
    def _split_key_value(line: str) -> tuple[str, str] | None:
        in_single = False
        in_double = False
        escaped = False
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == ":" and not in_single and not in_double:
                if idx + 1 == len(line) or line[idx + 1].isspace():
                    key = line[:idx].strip()
                    val = line[idx + 1 :].strip()
                    return key, val
        return None

    @classmethod
    def _unquote(cls, token: str) -> str:
        token = token.strip()
        if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
            return json.loads(token)
        if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
            return token[1:-1].replace("''", "'")
        return token

    @classmethod
    def _split_flow_items(cls, body: str) -> list[str]:
        items: list[str] = []
        current: list[str] = []
        depth_bracket = 0
        depth_brace = 0
        in_single = False
        in_double = False
        escaped = False
        for ch in body:
            if escaped:
                current.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_double:
                current.append(ch)
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                current.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                current.append(ch)
            elif not in_single and not in_double:
                if ch == "[":
                    depth_bracket += 1
                    current.append(ch)
                elif ch == "]":
                    depth_bracket -= 1
                    current.append(ch)
                elif ch == "{":
                    depth_brace += 1
                    current.append(ch)
                elif ch == "}":
                    depth_brace -= 1
                    current.append(ch)
                elif ch == "," and depth_bracket == 0 and depth_brace == 0:
                    items.append("".join(current).strip())
                    current = []
                else:
                    current.append(ch)
            else:
                current.append(ch)
        tail = "".join(current).strip()
        if tail:
            items.append(tail)
        return items

    @classmethod
    def _parse_scalar(cls, raw_val: str) -> Any:
        val = cls._strip_inline_comment(raw_val).strip()
        if not val or val in ("null", "Null", "NULL", "~"):
            return None
        if val in ("true", "True", "TRUE"):
            return True
        if val in ("false", "False", "FALSE"):
            return False
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            return json.loads(val)
        if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            return val[1:-1].replace("''", "'")
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                return []
            return [cls._parse_scalar(item) for item in cls._split_flow_items(inner)]
        if val.startswith("{") and val.endswith("}"):
            inner = val[1:-1].strip()
            if not inner:
                return {}
            result: dict[str, Any] = {}
            for pair in cls._split_flow_items(inner):
                kv = cls._split_key_value(pair)
                if kv is None:
                    raise ValueError(f"Invalid flow mapping entry: {pair!r}")
                result[cls._unquote(kv[0])] = cls._parse_scalar(kv[1])
            return result
        if re.fullmatch(r"[+-]?[0-9]+", val):
            return int(val)
        if re.fullmatch(r"[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", val):
            return float(val)
        return val

    def _parse_block_scalar(self, parent_indent: int, style: str) -> str:
        collected: list[tuple[int, str]] = []
        base_indent: int | None = None
        while self.pos < len(self.lines):
            indent, content = self.lines[self.pos]
            if indent <= parent_indent:
                break
            if base_indent is None:
                base_indent = indent
            extra = " " * max(0, indent - base_indent)
            collected.append((indent, extra + content))
            self.pos += 1
        lines = [item[1] for item in collected]
        if style.startswith(">"):
            return " ".join(lines)
        return "\n".join(lines)

    def _parse_block(self, expected_indent: int) -> Any:
        if self.pos >= len(self.lines):
            return None
        indent, content = self.lines[self.pos]
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _parse_sequence(self, seq_indent: int) -> list[Any]:
        items: list[Any] = []
        while self.pos < len(self.lines):
            indent, content = self.lines[self.pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ValueError(f"Unexpected indentation in sequence near: {content!r}")
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            self.pos += 1
            if not rest:
                if self.pos < len(self.lines) and self.lines[self.pos][0] > seq_indent:
                    items.append(self._parse_block(self.lines[self.pos][0]))
                else:
                    items.append(None)
                continue
            kv = self._split_key_value(rest)
            if kv is not None and not (rest.startswith("{") or rest.startswith("[")):
                entry: dict[str, Any] = {}
                key = self._unquote(kv[0])
                val_str = self._strip_inline_comment(kv[1]).strip()
                item_indent = seq_indent + 2
                if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                    entry[key] = self._parse_block_scalar(seq_indent, val_str)
                elif not val_str:
                    if self.pos < len(self.lines) and self.lines[self.pos][0] > seq_indent:
                        entry[key] = self._parse_block(self.lines[self.pos][0])
                    else:
                        entry[key] = None
                else:
                    entry[key] = self._parse_scalar(val_str)
                while self.pos < len(self.lines) and self.lines[self.pos][0] >= item_indent:
                    sub_indent, sub_content = self.lines[self.pos]
                    if sub_indent != item_indent:
                        break
                    if sub_content == "-" or sub_content.startswith("- "):
                        break
                    sub_kv = self._split_key_value(sub_content)
                    if sub_kv is None:
                        break
                    self.pos += 1
                    sub_key = self._unquote(sub_kv[0])
                    sub_val = self._strip_inline_comment(sub_kv[1]).strip()
                    if sub_val in ("|", "|-", "|+", ">", ">-", ">+"):
                        entry[sub_key] = self._parse_block_scalar(sub_indent, sub_val)
                    elif not sub_val:
                        if self.pos < len(self.lines) and self.lines[self.pos][0] > sub_indent:
                            entry[sub_key] = self._parse_block(self.lines[self.pos][0])
                        else:
                            entry[sub_key] = None
                    else:
                        entry[sub_key] = self._parse_scalar(sub_val)
                items.append(entry)
            else:
                items.append(self._parse_scalar(rest))
        return items

    def _parse_mapping(self, map_indent: int) -> dict[str, Any]:
        mapping: dict[str, Any] = {}
        while self.pos < len(self.lines):
            indent, content = self.lines[self.pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ValueError(f"Unexpected indentation in mapping near: {content!r}")
            if content == "-" or content.startswith("- "):
                break
            kv = self._split_key_value(content)
            if kv is None:
                raise ValueError(f"Expected key: value pair near: {content!r}")
            self.pos += 1
            key = self._unquote(kv[0])
            val_str = self._strip_inline_comment(kv[1]).strip()
            if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                mapping[key] = self._parse_block_scalar(indent, val_str)
            elif not val_str:
                if self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                    mapping[key] = self._parse_block(self.lines[self.pos][0])
                else:
                    mapping[key] = None
            else:
                mapping[key] = self._parse_scalar(val_str)
        return mapping


def parse_openapi_text(text: str) -> dict[str, Any]:
    """Parse an OpenAPI 3.x document from either JSON or YAML text."""
    stripped = text.lstrip()
    if not stripped:
        raise ValueError("Empty OpenAPI document.")
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
    else:
        parsed = SimpleYamlParser(text).parse()
    if not isinstance(parsed, dict):
        raise ValueError("OpenAPI root document must be a JSON object or YAML mapping.")
    return parsed


def load_openapi_document(path: str | Path) -> dict[str, Any]:
    """Load an OpenAPI JSON or YAML file from disk."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"OpenAPI file not found: {file_path}")
    return parse_openapi_text(file_path.read_text(encoding="utf-8"))


class JsonPointerResolver:
    """RFC 6901 JSON Pointer resolver and cycle-safe OpenAPI 3.1 $ref expander."""

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.circular_refs: list[str] = []

    @staticmethod
    def decode_token(token: str) -> str:
        return token.replace("~1", "/").replace("~0", "~")

    @staticmethod
    def encode_token(token: str) -> str:
        return token.replace("~", "~0").replace("/", "~1")

    def resolve_pointer(self, pointer: str) -> Any:
        if pointer == "#" or pointer == "":
            return self.document
        if not pointer.startswith("#/"):
            raise ValueError(f"Only local document JSON Pointers (#/...) are supported: {pointer}")
        current: Any = self.document
        for raw_segment in pointer[2:].split("/"):
            segment = self.decode_token(raw_segment)
            if isinstance(current, dict):
                if segment not in current:
                    raise KeyError(f"JSON Pointer segment {segment!r} not found in {pointer}")
                current = current[segment]
            elif isinstance(current, list):
                index = int(segment)
                current = current[index]
            else:
                raise KeyError(f"Cannot traverse non-container at segment {segment!r} in {pointer}")
        return current

    def dereference(
        self,
        node: Any,
        stack: tuple[str, ...] = (),
        current_pointer: str = "#",
    ) -> Any:
        """Recursively expand $ref nodes while guarding against circular references."""
        if isinstance(node, list):
            return [
                self.dereference(item, stack, f"{current_pointer}/{idx}")
                for idx, item in enumerate(node)
            ]
        if not isinstance(node, dict):
            return node

        active_stack = stack if current_pointer in stack else stack + (current_pointer,)

        if "$ref" in node and isinstance(node["$ref"], str):
            ref = node["$ref"]
            if ref in active_stack:
                if ref not in self.circular_refs:
                    self.circular_refs.append(ref)
                placeholder: dict[str, Any] = {"x-circular-ref": ref}
                for key, value in node.items():
                    if key != "$ref":
                        placeholder[key] = self.dereference(
                            value,
                            active_stack,
                            f"{current_pointer}/{self.encode_token(str(key))}",
                        )
                return placeholder
            target = self.resolve_pointer(ref)
            resolved_target = self.dereference(copy.deepcopy(target), active_stack + (ref,), ref)
            # OpenAPI 3.1 allows sibling keywords alongside $ref
            if isinstance(resolved_target, dict):
                merged = dict(resolved_target)
                for key, value in node.items():
                    if key != "$ref":
                        merged[key] = self.dereference(
                            value,
                            active_stack,
                            f"{current_pointer}/{self.encode_token(str(key))}",
                        )
                return merged
            return resolved_target
        return {
            key: self.dereference(
                val,
                active_stack,
                f"{current_pointer}/{self.encode_token(str(key))}",
            )
            for key, val in node.items()
        }


def canonicalize_path(path_template: str) -> tuple[str, list[str]]:
    """Convert '/users/{userId}/orders/{orderId}' into ('/users/{}/orders/{}', ['userId', 'orderId'])."""
    param_names = re.findall(r"\{([^}]+)\}", path_template)
    signature = re.sub(r"\{[^}]+\}", "{}", path_template)
    return signature, param_names


def extract_schema_types(schema: dict[str, Any]) -> set[str]:
    """Normalize JSON Schema 2020-12 type arrays and OpenAPI 3.0 nullable into a canonical set."""
    if not isinstance(schema, dict):
        return set()
    raw_type = schema.get("type")
    types: set[str] = set()
    if isinstance(raw_type, str):
        types.add(raw_type)
    elif isinstance(raw_type, list):
        for item in raw_type:
            if isinstance(item, str):
                types.add(item)
    if schema.get("nullable") is True:
        types.add("null")
    return types


def merge_all_of(schema: dict[str, Any]) -> dict[str, Any]:
    """Flatten top-level allOf schemas into a merged effective schema view."""
    if not isinstance(schema, dict) or "allOf" not in schema:
        return schema if isinstance(schema, dict) else {}
    merged: dict[str, Any] = {k: v for k, v in schema.items() if k != "allOf"}
    merged_props: dict[str, Any] = dict(merged.get("properties", {}))
    merged_req: set[str] = set(merged.get("required", []))
    for branch in schema.get("allOf", []):
        if not isinstance(branch, dict):
            continue
        flat_branch = merge_all_of(branch)
        if "properties" in flat_branch and isinstance(flat_branch["properties"], dict):
            merged_props.update(flat_branch["properties"])
        if "required" in flat_branch and isinstance(flat_branch["required"], list):
            merged_req.update(flat_branch["required"])
        for key, value in flat_branch.items():
            if key not in ("properties", "required") and key not in merged:
                merged[key] = value
    if merged_props:
        merged["properties"] = merged_props
    if merged_req:
        merged["required"] = sorted(merged_req)
    return merged


def _parse_iso_date(value: Any) -> datetime.date | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if "T" in text:
        text = text.split("T", 1)[0]
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def _schema_variant_signature(variant: dict[str, Any]) -> str:
    flat = merge_all_of(variant)
    types = sorted(extract_schema_types(flat))
    props = sorted(flat.get("properties", {}).keys()) if isinstance(flat.get("properties"), dict) else []
    req = sorted(flat.get("required", [])) if isinstance(flat.get("required"), list) else []
    enum_vals = flat.get("enum")
    return json.dumps(
        {
            "types": types,
            "props": props,
            "required": req,
            "enum": enum_vals,
            "const": flat.get("const"),
            "circ": flat.get("x-circular-ref"),
        },
        sort_keys=True,
    )


def compute_semver_recommendation(base_version: str, findings: list[Finding]) -> tuple[str, str]:
    """Calculate SemVer bump tier (MAJOR/MINOR/PATCH/NONE) and next version string."""
    has_breaking = any(f.severity == "BREAKING" for f in findings)
    has_minor = any(f.severity == "NON_BREAKING" for f in findings)
    has_patch = any(f.severity in ("INFO", "WARNING") for f in findings)

    if has_breaking:
        bump = "MAJOR"
    elif has_minor:
        bump = "MINOR"
    elif has_patch:
        bump = "PATCH"
    else:
        bump = "NONE"

    match = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", base_version or "0.0.0")
    if not match:
        major, minor, patch = 0, 1, 0
    else:
        major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))

    if bump == "MAJOR":
        next_ver = f"{major + 1}.0.0"
    elif bump == "MINOR":
        next_ver = f"{major}.{minor + 1}.0"
    elif bump == "PATCH":
        next_ver = f"{major}.{minor}.{patch + 1}"
    else:
        next_ver = f"{major}.{minor}.{patch}"
    return bump, next_ver


class OpenAPIContractDiffEngine:
    """Offline semantic diff and API governance evaluator for OpenAPI 3.1 contracts."""

    def __init__(
        self,
        reference_date: datetime.date | None = None,
        min_sunset_days: int = 30,
    ) -> None:
        self.reference_date = reference_date or datetime.date(2026, 1, 1)
        self.min_sunset_days = min_sunset_days

    def compare(self, base_doc: dict[str, Any], target_doc: dict[str, Any]) -> DiffReport:
        base_resolver = JsonPointerResolver(base_doc)
        target_resolver = JsonPointerResolver(target_doc)
        base_resolved = base_resolver.dereference(base_doc)
        target_resolved = target_resolver.dereference(target_doc)

        findings: list[Finding] = []
        self._compare_info(base_resolved, target_resolved, findings)
        self._compare_paths(base_resolved, target_resolved, findings)
        self._audit_governance_policies(target_resolved, findings)

        breaking = sum(1 for f in findings if f.severity == "BREAKING")
        warnings = sum(1 for f in findings if f.severity == "WARNING")
        non_breaking = sum(1 for f in findings if f.severity == "NON_BREAKING")
        info = sum(1 for f in findings if f.severity == "INFO")

        base_info = base_doc.get("info", {}) if isinstance(base_doc.get("info"), dict) else {}
        target_info = target_doc.get("info", {}) if isinstance(target_doc.get("info"), dict) else {}
        base_ver = str(base_info.get("version", "0.0.0"))
        target_ver = str(target_info.get("version", "0.0.0"))
        bump, recommended = compute_semver_recommendation(base_ver, findings)

        circular = sorted(set(base_resolver.circular_refs + target_resolver.circular_refs))
        return DiffReport(
            base_title=str(base_info.get("title", "Untitled API")),
            base_version=base_ver,
            target_title=str(target_info.get("title", "Untitled API")),
            target_version=target_ver,
            openapi_version_base=str(base_doc.get("openapi", "unknown")),
            openapi_version_target=str(target_doc.get("openapi", "unknown")),
            findings=findings,
            breaking_count=breaking,
            warning_count=warnings,
            non_breaking_count=non_breaking,
            info_count=info,
            semver_bump=bump,
            recommended_version=recommended,
            circular_refs_detected=circular,
        )

    def _emit(
        self,
        findings: list[Finding],
        rule_id: str,
        location: str,
        message: str,
        old_value: Any = None,
        new_value: Any = None,
        remediation: str = "",
    ) -> None:
        meta = RULE_CATALOG[rule_id]
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=meta["severity"],
                category=meta["category"],
                location=location,
                message=message,
                old_value=old_value,
                new_value=new_value,
                remediation=remediation,
            )
        )

    def _compare_info(
        self,
        base_doc: dict[str, Any],
        target_doc: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        base_info = base_doc.get("info", {}) or {}
        target_info = target_doc.get("info", {}) or {}
        for field_name in ("title", "description", "summary", "termsOfService"):
            if base_info.get(field_name) != target_info.get(field_name):
                self._emit(
                    findings,
                    "OAPI-024",
                    f"info.{field_name}",
                    f"API metadata field '{field_name}' changed.",
                    old_value=base_info.get(field_name),
                    new_value=target_info.get(field_name),
                    remediation="No client action required; bump PATCH if releasing documentation updates.",
                )

    def _compare_paths(
        self,
        base_doc: dict[str, Any],
        target_doc: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        base_paths: dict[str, Any] = base_doc.get("paths", {}) or {}
        target_paths: dict[str, Any] = target_doc.get("paths", {}) or {}

        base_by_sig: dict[str, tuple[str, list[str]]] = {}
        for raw_path in base_paths:
            sig, params = canonicalize_path(raw_path)
            base_by_sig[sig] = (raw_path, params)

        target_by_sig: dict[str, tuple[str, list[str]]] = {}
        for raw_path in target_paths:
            sig, params = canonicalize_path(raw_path)
            target_by_sig[sig] = (raw_path, params)

        for sig, (base_raw_path, base_params) in base_by_sig.items():
            if sig not in target_by_sig:
                # Check if path was removed without deprecation notice
                base_item = base_paths[base_raw_path] or {}
                self._emit(
                    findings,
                    "OAPI-001",
                    f"paths.{base_raw_path}",
                    f"Endpoint path '{base_raw_path}' was removed from the contract.",
                    old_value=base_raw_path,
                    new_value=None,
                    remediation="Restore the path or publish a new major API version with a deprecation sunset window.",
                )
                for method in HTTP_METHODS:
                    op = base_item.get(method)
                    if isinstance(op, dict) and not op.get("deprecated"):
                        self._emit(
                            findings,
                            "OAPI-021",
                            f"paths.{base_raw_path}.{method}",
                            f"Operation {method.upper()} {base_raw_path} was removed without prior 'deprecated: true' notice.",
                            old_value=False,
                            new_value="removed",
                            remediation="Mark operations deprecated with an x-sunset date before removing them.",
                        )
                continue

            target_raw_path, target_params = target_by_sig[sig]
            if base_params != target_params:
                self._emit(
                    findings,
                    "OAPI-017",
                    f"paths.{target_raw_path}",
                    f"Path template parameter(s) renamed from {base_params} to {target_params}.",
                    old_value=base_raw_path,
                    new_value=target_raw_path,
                    remediation="Keep path template parameter names stable to preserve generated SDK method signatures.",
                )

            self._compare_path_item(
                base_raw_path,
                base_paths[base_raw_path] or {},
                target_paths[target_raw_path] or {},
                base_doc,
                target_doc,
                findings,
            )

        for sig, (target_raw_path, _) in target_by_sig.items():
            if sig not in base_by_sig:
                self._emit(
                    findings,
                    "OAPI-023",
                    f"paths.{target_raw_path}",
                    f"New endpoint path '{target_raw_path}' was added.",
                    old_value=None,
                    new_value=target_raw_path,
                    remediation="Additive change; safe for a MINOR release.",
                )

    def _compare_path_item(
        self,
        path_label: str,
        base_item: dict[str, Any],
        target_item: dict[str, Any],
        base_doc: dict[str, Any],
        target_doc: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        base_path_params = base_item.get("parameters", []) or []
        target_path_params = target_item.get("parameters", []) or []

        for method in HTTP_METHODS:
            base_op = base_item.get(method)
            target_op = target_item.get(method)
            op_loc = f"paths.{path_label}.{method}"

            if isinstance(base_op, dict) and not isinstance(target_op, dict):
                self._emit(
                    findings,
                    "OAPI-002",
                    op_loc,
                    f"HTTP method {method.upper()} was removed from '{path_label}'.",
                    old_value=method,
                    new_value=None,
                    remediation="Keep the method available during the deprecation period or bump MAJOR version.",
                )
                if not base_op.get("deprecated"):
                    self._emit(
                        findings,
                        "OAPI-021",
                        op_loc,
                        f"HTTP method {method.upper()} on '{path_label}' was removed without prior deprecation.",
                        old_value=False,
                        new_value="removed",
                        remediation="Deprecate operations with RFC 8594 Sunset headers before removal.",
                    )
                continue

            if not isinstance(base_op, dict) and isinstance(target_op, dict):
                self._emit(
                    findings,
                    "OAPI-023",
                    op_loc,
                    f"New HTTP method {method.upper()} was added to '{path_label}'.",
                    old_value=None,
                    new_value=method,
                    remediation="Additive capability; bump MINOR version.",
                )
                continue

            if isinstance(base_op, dict) and isinstance(target_op, dict):
                self._compare_operation(
                    op_loc,
                    base_op,
                    target_op,
                    base_path_params,
                    target_path_params,
                    base_doc,
                    target_doc,
                    findings,
                )

    def _merge_parameters(
        self,
        path_params: list[dict[str, Any]],
        op_params: list[dict[str, Any]],
    ) -> dict[tuple[str, str], dict[str, Any]]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for p in path_params:
            if isinstance(p, dict) and "name" in p and "in" in p:
                merged[(str(p["name"]), str(p["in"]))] = p
        for p in op_params:
            if isinstance(p, dict) and "name" in p and "in" in p:
                merged[(str(p["name"]), str(p["in"]))] = p
        return merged

    def _compare_operation(
        self,
        op_loc: str,
        base_op: dict[str, Any],
        target_op: dict[str, Any],
        base_path_params: list[dict[str, Any]],
        target_path_params: list[dict[str, Any]],
        base_doc: dict[str, Any],
        target_doc: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        # 1. Parameters
        base_params = self._merge_parameters(base_path_params, base_op.get("parameters", []) or [])
        target_params = self._merge_parameters(target_path_params, target_op.get("parameters", []) or [])
        self._compare_parameters(op_loc, base_params, target_params, findings)

        # 2. Request Body
        self._compare_request_body(
            op_loc,
            base_op.get("requestBody"),
            target_op.get("requestBody"),
            findings,
        )

        # 3. Responses
        self._compare_responses(
            op_loc,
            base_op.get("responses", {}) or {},
            target_op.get("responses", {}) or {},
            findings,
        )

        # 4. Security
        self._compare_security(op_loc, base_doc, target_doc, base_op, target_op, findings)

        # 5. Non-functional metadata check
        for meta_key in ("summary", "description"):
            if base_op.get(meta_key) != target_op.get(meta_key):
                self._emit(
                    findings,
                    "OAPI-024",
                    f"{op_loc}.{meta_key}",
                    f"Operation {meta_key} updated.",
                    old_value=base_op.get(meta_key),
                    new_value=target_op.get(meta_key),
                )

    def _compare_parameters(
        self,
        op_loc: str,
        base_params: dict[tuple[str, str], dict[str, Any]],
        target_params: dict[tuple[str, str], dict[str, Any]],
        findings: list[Finding],
    ) -> None:
        base_by_name = {name: loc for (name, loc) in base_params}
        target_by_name = {name: loc for (name, loc) in target_params}

        for (name, loc), base_p in base_params.items():
            if (name, loc) not in target_params:
                if name in target_by_name and target_by_name[name] != loc:
                    self._emit(
                        findings,
                        "OAPI-005",
                        f"{op_loc}.parameters.{name}",
                        f"Parameter '{name}' moved location from '{loc}' to '{target_by_name[name]}'.",
                        old_value=loc,
                        new_value=target_by_name[name],
                        remediation="Add the new parameter alongside the existing one instead of relocating it.",
                    )
                else:
                    self._emit(
                        findings,
                        "OAPI-005",
                        f"{op_loc}.parameters.{name}",
                        f"Request parameter '{name}' (in={loc}) was removed.",
                        old_value=f"{loc}:{name}",
                        new_value=None,
                        remediation="Retain the parameter as ignored/deprecated until the next major release.",
                    )
                continue

            target_p = target_params[(name, loc)]
            base_req = bool(base_p.get("required", loc == "path"))
            target_req = bool(target_p.get("required", loc == "path"))
            if not base_req and target_req:
                self._emit(
                    findings,
                    "OAPI-004",
                    f"{op_loc}.parameters.{name}",
                    f"Optional request parameter '{name}' (in={loc}) became required.",
                    old_value=False,
                    new_value=True,
                    remediation="Supply a server-side default value instead of marking the parameter required.",
                )

            base_schema = base_p.get("schema", {}) or {}
            target_schema = target_p.get("schema", {}) or {}
            self._compare_schema(
                f"{op_loc}.parameters.{name}.schema",
                base_schema,
                target_schema,
                direction="request",
                findings=findings,
            )

        for (name, loc), target_p in target_params.items():
            if (name, loc) in base_params:
                continue
            if name in base_by_name:
                # Already reported as relocation under OAPI-005
                continue
            target_req = bool(target_p.get("required", loc == "path"))
            if target_req:
                self._emit(
                    findings,
                    "OAPI-003",
                    f"{op_loc}.parameters.{name}",
                    f"New required request parameter '{name}' (in={loc}) was added.",
                    old_value=None,
                    new_value=f"{loc}:{name}:required",
                    remediation="Make the new parameter optional with a sensible default.",
                )
            else:
                self._emit(
                    findings,
                    "OAPI-023",
                    f"{op_loc}.parameters.{name}",
                    f"New optional request parameter '{name}' (in={loc}) was added.",
                    old_value=None,
                    new_value=f"{loc}:{name}:optional",
                )

    def _compare_request_body(
        self,
        op_loc: str,
        base_body: dict[str, Any] | None,
        target_body: dict[str, Any] | None,
        findings: list[Finding],
    ) -> None:
        if not base_body and not target_body:
            return
        if not base_body and isinstance(target_body, dict):
            if target_body.get("required"):
                self._emit(
                    findings,
                    "OAPI-006",
                    f"{op_loc}.requestBody",
                    "A required requestBody was added to an operation that previously took none.",
                    old_value=None,
                    new_value={"required": True},
                    remediation="Keep the new requestBody optional (required: false).",
                )
            else:
                self._emit(
                    findings,
                    "OAPI-023",
                    f"{op_loc}.requestBody",
                    "An optional requestBody was added.",
                    old_value=None,
                    new_value={"required": False},
                )
            return
        if isinstance(base_body, dict) and not target_body:
            for mt in (base_body.get("content", {}) or {}):
                self._emit(
                    findings,
                    "OAPI-007",
                    f"{op_loc}.requestBody.content.{mt}",
                    f"Request body and media type '{mt}' were removed.",
                    old_value=mt,
                    new_value=None,
                    remediation="Accept and ignore legacy request bodies until major version bump.",
                )
            return

        assert isinstance(base_body, dict) and isinstance(target_body, dict)
        if not base_body.get("required", False) and target_body.get("required", False):
            self._emit(
                findings,
                "OAPI-006",
                f"{op_loc}.requestBody.required",
                "Operation requestBody changed from optional to required.",
                old_value=False,
                new_value=True,
                remediation="Accept empty payloads with defaults instead of requiring a body.",
            )

        base_content = base_body.get("content", {}) or {}
        target_content = target_body.get("content", {}) or {}
        for media_type, base_mt in base_content.items():
            if media_type not in target_content:
                self._emit(
                    findings,
                    "OAPI-007",
                    f"{op_loc}.requestBody.content.{media_type}",
                    f"Request media type '{media_type}' was removed.",
                    old_value=media_type,
                    new_value=None,
                    remediation="Continue accepting the legacy Content-Type alongside any new format.",
                )
                continue
            target_mt = target_content[media_type] or {}
            self._compare_schema(
                f"{op_loc}.requestBody.content.{media_type}.schema",
                (base_mt or {}).get("schema", {}) or {},
                target_mt.get("schema", {}) or {},
                direction="request",
                findings=findings,
            )

        for media_type in target_content:
            if media_type not in base_content:
                self._emit(
                    findings,
                    "OAPI-023",
                    f"{op_loc}.requestBody.content.{media_type}",
                    f"New request media type '{media_type}' was added.",
                    old_value=None,
                    new_value=media_type,
                )

    def _compare_responses(
        self,
        op_loc: str,
        base_responses: dict[str, Any],
        target_responses: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        for raw_code, base_resp in base_responses.items():
            code = str(raw_code)
            target_resp = target_responses.get(code)
            if target_resp is None:
                self._emit(
                    findings,
                    "OAPI-012",
                    f"{op_loc}.responses.{code}",
                    f"Documented response status code '{code}' was removed.",
                    old_value=code,
                    new_value=None,
                    remediation="Preserve documented response status codes for backward compatibility.",
                )
                continue

            base_content = (base_resp or {}).get("content", {}) or {}
            target_content = (target_resp or {}).get("content", {}) or {}
            for media_type, base_mt in base_content.items():
                if media_type not in target_content:
                    self._emit(
                        findings,
                        "OAPI-013",
                        f"{op_loc}.responses.{code}.content.{media_type}",
                        f"Response media type '{media_type}' was removed for HTTP {code}.",
                        old_value=media_type,
                        new_value=None,
                        remediation="Support content negotiation to retain legacy response representations.",
                    )
                    continue
                target_mt = target_content[media_type] or {}
                self._compare_schema(
                    f"{op_loc}.responses.{code}.content.{media_type}.schema",
                    (base_mt or {}).get("schema", {}) or {},
                    target_mt.get("schema", {}) or {},
                    direction="response",
                    findings=findings,
                )

            for media_type in target_content:
                if media_type not in base_content:
                    self._emit(
                        findings,
                        "OAPI-023",
                        f"{op_loc}.responses.{code}.content.{media_type}",
                        f"New response media type '{media_type}' was added for HTTP {code}.",
                        old_value=None,
                        new_value=media_type,
                    )

        for raw_code in target_responses:
            code = str(raw_code)
            if code not in base_responses:
                self._emit(
                    findings,
                    "OAPI-023",
                    f"{op_loc}.responses.{code}",
                    f"New response status code '{code}' was documented.",
                    old_value=None,
                    new_value=code,
                )

    def _effective_security(
        self,
        doc: dict[str, Any],
        op: dict[str, Any],
    ) -> list[dict[str, list[str]]]:
        raw = op.get("security") if "security" in op else doc.get("security")
        if not raw:
            return []
        normalized: list[dict[str, list[str]]] = []
        for entry in raw:
            if isinstance(entry, dict):
                normalized.append({str(k): list(v or []) for k, v in entry.items()})
        return normalized

    def _compare_security(
        self,
        op_loc: str,
        base_doc: dict[str, Any],
        target_doc: dict[str, Any],
        base_op: dict[str, Any],
        target_op: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        base_sec = self._effective_security(base_doc, base_op)
        target_sec = self._effective_security(target_doc, target_op)

        base_public = len(base_sec) == 0 or any(len(alt) == 0 for alt in base_sec)
        target_public = len(target_sec) == 0 or any(len(alt) == 0 for alt in target_sec)

        if base_public and not target_public:
            self._emit(
                findings,
                "OAPI-018",
                f"{op_loc}.security",
                "Previously unauthenticated operation now requires authentication.",
                old_value=base_sec,
                new_value=target_sec,
                remediation="Maintain anonymous access during migration or release under a new major version.",
            )
            return

        if not base_public and not target_public:
            # Every previous security alternative must still be satisfied by at least one new alternative
            for old_alt in base_sec:
                satisfied = False
                for new_alt in target_sec:
                    if set(new_alt.keys()).issubset(set(old_alt.keys())):
                        scopes_ok = all(
                            set(new_alt[scheme]).issubset(set(old_alt[scheme]))
                            for scheme in new_alt
                        )
                        if scopes_ok:
                            satisfied = True
                            break
                if not satisfied:
                    self._emit(
                        findings,
                        "OAPI-018",
                        f"{op_loc}.security",
                        f"Previously accepted security alternative {old_alt} is no longer sufficient.",
                        old_value=old_alt,
                        new_value=target_sec,
                        remediation="Accept both old and new auth schemes/scopes concurrently during migration.",
                    )

        # Also detect removed referenced securityScheme definitions
        base_schemes = (base_doc.get("components", {}) or {}).get("securitySchemes", {}) or {}
        target_schemes = (target_doc.get("components", {}) or {}).get("securitySchemes", {}) or {}
        used_schemes = {scheme for alt in base_sec for scheme in alt}
        for scheme_name in sorted(used_schemes):
            if scheme_name in base_schemes and scheme_name not in target_schemes:
                self._emit(
                    findings,
                    "OAPI-018",
                    f"{op_loc}.security.{scheme_name}",
                    f"Referenced securityScheme '{scheme_name}' was removed from components.securitySchemes.",
                    old_value=scheme_name,
                    new_value=None,
                    remediation="Restore the security scheme definition until all clients migrate.",
                )

    def _compare_schema(
        self,
        loc: str,
        base_raw: dict[str, Any],
        target_raw: dict[str, Any],
        direction: str,
        findings: list[Finding],
    ) -> None:
        base = merge_all_of(base_raw)
        target = merge_all_of(target_raw)

        if not base or not target:
            return
        if "x-circular-ref" in base or "x-circular-ref" in target:
            return

        # 1. Type & nullability variance
        base_types = extract_schema_types(base)
        target_types = extract_schema_types(target)
        if base_types and target_types and base_types != target_types:
            base_has_null = "null" in base_types
            target_has_null = "null" in target_types
            base_non_null = base_types - {"null"}
            target_non_null = target_types - {"null"}

            if direction == "request":
                # Contravariant: target must accept everything base accepted
                if base_has_null and not target_has_null:
                    self._emit(
                        findings,
                        "OAPI-019",
                        loc,
                        "Request schema removed nullability (null is no longer accepted).",
                        old_value=sorted(base_types),
                        new_value=sorted(target_types),
                        remediation="Continue accepting null values or normalize null to a default server-side.",
                    )
                # Number subsumes integer in JSON Schema
                effective_base = set(base_non_null)
                effective_target = set(target_non_null)
                if "number" in effective_target:
                    effective_target.add("integer")
                if not effective_base.issubset(effective_target):
                    self._emit(
                        findings,
                        "OAPI-009",
                        loc,
                        f"Request schema type narrowed from {sorted(base_non_null)} to {sorted(target_non_null)}.",
                        old_value=sorted(base_types),
                        new_value=sorted(target_types),
                        remediation="Accept both old and new input types via a union (type array or oneOf).",
                    )
            else:
                # Covariant response: target must be a subset of base
                if not base_has_null and target_has_null:
                    self._emit(
                        findings,
                        "OAPI-019",
                        loc,
                        "Response schema became nullable where previously non-null.",
                        old_value=sorted(base_types),
                        new_value=sorted(target_types),
                        remediation="Guarantee a non-null fallback value or introduce a new nullable field.",
                    )
                effective_base = set(base_non_null)
                effective_target = set(target_non_null)
                if "number" in effective_base:
                    effective_base.add("integer")
                if not effective_target.issubset(effective_base):
                    self._emit(
                        findings,
                        "OAPI-015",
                        loc,
                        f"Response schema type widened or changed from {sorted(base_non_null)} to {sorted(target_non_null)}.",
                        old_value=sorted(base_types),
                        new_value=sorted(target_types),
                        remediation="Emit the original type or add a new sibling field with the updated type.",
                    )

        # 2. Enum variance
        base_enum = base.get("enum")
        target_enum = target.get("enum")
        if isinstance(base_enum, list) and isinstance(target_enum, list):
            if direction == "request":
                removed = [v for v in base_enum if v not in target_enum]
                if removed:
                    self._emit(
                        findings,
                        "OAPI-010",
                        f"{loc}.enum",
                        f"Request enum removed previously valid value(s): {removed}.",
                        old_value=base_enum,
                        new_value=target_enum,
                        remediation="Keep deprecated enum values accepted server-side during the deprecation window.",
                    )
            else:
                added = [v for v in target_enum if v not in base_enum]
                if added:
                    self._emit(
                        findings,
                        "OAPI-016",
                        f"{loc}.enum",
                        f"Response enum added new value(s): {added}, which may break exhaustive client switches.",
                        old_value=base_enum,
                        new_value=target_enum,
                        remediation="Gate new response enum values behind opt-in negotiation or a new field.",
                    )

        # 3. Request constraints tightening
        if direction == "request":
            self._compare_request_constraints(loc, base, target, findings)

        # 4. Object properties & required fields
        base_props = base.get("properties", {}) if isinstance(base.get("properties"), dict) else {}
        target_props = target.get("properties", {}) if isinstance(target.get("properties"), dict) else {}
        base_req = set(base.get("required", []) or [])
        target_req = set(target.get("required", []) or [])

        if direction == "request":
            for req_prop in sorted(target_req - base_req):
                self._emit(
                    findings,
                    "OAPI-008",
                    f"{loc}.properties.{req_prop}",
                    f"Request property '{req_prop}' became required.",
                    old_value=req_prop in base_req,
                    new_value=True,
                    remediation="Keep new request properties optional with server-side default fallbacks.",
                )
            for prop_name, target_prop_schema in target_props.items():
                if prop_name not in base_props and prop_name not in target_req:
                    self._emit(
                        findings,
                        "OAPI-023",
                        f"{loc}.properties.{prop_name}",
                        f"New optional request property '{prop_name}' was added.",
                        old_value=None,
                        new_value=prop_name,
                    )
        else:
            for prop_name in sorted(base_props):
                if prop_name not in target_props:
                    self._emit(
                        findings,
                        "OAPI-014",
                        f"{loc}.properties.{prop_name}",
                        f"Response property '{prop_name}' was removed.",
                        old_value=prop_name,
                        new_value=None,
                        remediation="Deprecate the property and continue populating it until the next major version.",
                    )
            for req_prop in sorted(base_req - target_req):
                if req_prop in target_props:
                    self._emit(
                        findings,
                        "OAPI-014",
                        f"{loc}.properties.{req_prop}",
                        f"Previously required response property '{req_prop}' became optional.",
                        old_value=True,
                        new_value=False,
                        remediation="Keep returning the field consistently for backward compatibility.",
                    )
            for prop_name in sorted(target_props):
                if prop_name not in base_props:
                    self._emit(
                        findings,
                        "OAPI-023",
                        f"{loc}.properties.{prop_name}",
                        f"New response property '{prop_name}' was added.",
                        old_value=None,
                        new_value=prop_name,
                    )

        # Recurse into common properties
        for prop_name in sorted(set(base_props) & set(target_props)):
            self._compare_schema(
                f"{loc}.properties.{prop_name}",
                base_props[prop_name],
                target_props[prop_name],
                direction=direction,
                findings=findings,
            )

        # 5. Array items recursion
        if isinstance(base.get("items"), dict) and isinstance(target.get("items"), dict):
            self._compare_schema(
                f"{loc}.items",
                base["items"],
                target["items"],
                direction=direction,
                findings=findings,
            )

        # 6. Composition unions: oneOf / anyOf
        for keyword in ("oneOf", "anyOf"):
            base_variants = base.get(keyword)
            target_variants = target.get(keyword)
            if isinstance(base_variants, list) and isinstance(target_variants, list):
                base_sigs = {_schema_variant_signature(v) for v in base_variants if isinstance(v, dict)}
                target_sigs = {_schema_variant_signature(v) for v in target_variants if isinstance(v, dict)}
                if direction == "request" and not base_sigs.issubset(target_sigs):
                    self._emit(
                        findings,
                        "OAPI-022",
                        f"{loc}.{keyword}",
                        f"Request {keyword} union removed one or more previously accepted schema variants.",
                        old_value=len(base_sigs),
                        new_value=len(target_sigs),
                        remediation="Retain all existing request union variants for backward compatibility.",
                    )
                elif direction == "response" and not target_sigs.issubset(base_sigs):
                    self._emit(
                        findings,
                        "OAPI-022",
                        f"{loc}.{keyword}",
                        f"Response {keyword} union introduced a new variant that existing clients cannot parse.",
                        old_value=len(base_sigs),
                        new_value=len(target_sigs),
                        remediation="Introduce new polymorphic response variants only under version negotiation.",
                    )

    def _compare_request_constraints(
        self,
        loc: str,
        base: dict[str, Any],
        target: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        # Lower bounds tightened if increased or newly added
        for kw in ("minimum", "exclusiveMinimum", "minLength", "minItems"):
            old_v = base.get(kw)
            new_v = target.get(kw)
            if new_v is not None and (old_v is None or new_v > old_v):
                self._emit(
                    findings,
                    "OAPI-011",
                    f"{loc}.{kw}",
                    f"Request constraint '{kw}' tightened from {old_v} to {new_v}.",
                    old_value=old_v,
                    new_value=new_v,
                    remediation="Relax the lower bound or enforce only on a new API version.",
                )

        # Upper bounds tightened if decreased or newly added
        for kw in ("maximum", "exclusiveMaximum", "maxLength", "maxItems"):
            old_v = base.get(kw)
            new_v = target.get(kw)
            if new_v is not None and (old_v is None or new_v < old_v):
                self._emit(
                    findings,
                    "OAPI-011",
                    f"{loc}.{kw}",
                    f"Request constraint '{kw}' tightened from {old_v} to {new_v}.",
                    old_value=old_v,
                    new_value=new_v,
                    remediation="Avoid reducing maximum limits on existing request contracts.",
                )

        # Regex pattern added or modified
        old_pat = base.get("pattern")
        new_pat = target.get("pattern")
        if new_pat is not None and new_pat != old_pat:
            self._emit(
                findings,
                "OAPI-011",
                f"{loc}.pattern",
                f"Request regex pattern changed from {old_pat!r} to {new_pat!r}.",
                old_value=old_pat,
                new_value=new_pat,
                remediation="Verify that the new pattern strictly accepts a superset of legacy inputs.",
            )

        # additionalProperties tightened from permissive to false
        old_ap = base.get("additionalProperties", True)
        new_ap = target.get("additionalProperties", True)
        if old_ap is not False and new_ap is False:
            self._emit(
                findings,
                "OAPI-011",
                f"{loc}.additionalProperties",
                "Request schema disallowed additionalProperties (changed to false).",
                old_value=old_ap,
                new_value=False,
                remediation="Ignore unknown request properties instead of rejecting existing clients.",
            )

    def _audit_governance_policies(
        self,
        target_doc: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        paths = target_doc.get("paths", {}) or {}
        for path_name, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method in HTTP_METHODS:
                op = path_item.get(method)
                if not isinstance(op, dict):
                    continue
                if op.get("deprecated") is True:
                    op_loc = f"paths.{path_name}.{method}"
                    sunset_raw = op.get("x-sunset")
                    if not sunset_raw:
                        self._emit(
                            findings,
                            "OAPI-020",
                            op_loc,
                            f"Deprecated operation {method.upper()} {path_name} is missing an 'x-sunset' date.",
                            old_value=None,
                            new_value="missing",
                            remediation="Add an ISO-8601 x-sunset date (e.g., '2026-12-31') and emit RFC 8594 Sunset headers.",
                        )
                    else:
                        parsed_date = _parse_iso_date(sunset_raw)
                        if parsed_date is None:
                            self._emit(
                                findings,
                                "OAPI-021",
                                f"{op_loc}.x-sunset",
                                f"Malformed x-sunset date {sunset_raw!r}; expected ISO-8601 YYYY-MM-DD.",
                                old_value=None,
                                new_value=sunset_raw,
                                remediation="Use a valid ISO-8601 date string such as '2026-09-30'.",
                            )
                        else:
                            days_left = (parsed_date - self.reference_date).days
                            if days_left < self.min_sunset_days:
                                self._emit(
                                    findings,
                                    "OAPI-021",
                                    f"{op_loc}.x-sunset",
                                    f"x-sunset date {parsed_date.isoformat()} provides only {days_left} day(s) notice (minimum {self.min_sunset_days}).",
                                    old_value=self.min_sunset_days,
                                    new_value=days_left,
                                    remediation=f"Extend x-sunset to at least {self.min_sunset_days} days past the reference date.",
                                )


def render_json_report(report: DiffReport) -> str:
    """Serialize a DiffReport as deterministic formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def render_markdown_pr_summary(report: DiffReport) -> str:
    """Render a pull-request friendly Markdown governance report."""
    status_badge = "FAIL (Breaking Changes Detected)" if report.breaking_count > 0 else "PASS (Backward Compatible)"
    lines = [
        "## OpenAPI 3.1 Contract Governance Report",
        "",
        f"- **Gate Status:** `{status_badge}`",
        f"- **Contract:** `{report.base_title}` (`{report.base_version}` -> `{report.target_version}`)",
        f"- **Recommended SemVer Bump:** `{report.semver_bump}` -> `{report.recommended_version}`",
        f"- **Findings:** `{report.breaking_count}` Breaking | `{report.warning_count}` Warnings | `{report.non_breaking_count}` Additive | `{report.info_count}` Info",
        "",
    ]
    if report.circular_refs_detected:
        lines.append(f"- **Circular `$ref` Guards Triggered:** {', '.join(f'`{r}`' for r in report.circular_refs_detected)}")
        lines.append("")

    if not report.findings:
        lines.append("No contract differences were detected between the base and target specifications.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Rule | Severity | Location | Message |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        safe_msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.location}` | {safe_msg} |")

    breaking_items = [f for f in report.findings if f.severity == "BREAKING" and f.remediation]
    if breaking_items:
        lines.extend(["", "### Required Remediation Actions", ""])
        for f in breaking_items:
            lines.append(f"- **`{f.rule_id}` (`{f.location}`):** {f.remediation}")

    return "\n".join(lines)


def render_sarif_2_1_0(report: DiffReport, target_uri: str = "openapi.yaml") -> str:
    """Emit a standards-compliant SARIF 2.1.0 JSON report for code scanning pipelines."""
    severity_to_sarif = {
        "BREAKING": "error",
        "WARNING": "warning",
        "NON_BREAKING": "note",
        "INFO": "note",
    }

    rules = []
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        rules.append(
            {
                "id": rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["summary"]},
                "defaultConfiguration": {
                    "level": severity_to_sarif.get(meta["severity"], "note")
                },
                "properties": {
                    "category": meta["category"],
                    "contractSeverity": meta["severity"],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": severity_to_sarif.get(f.severity, "note"),
                "message": {"text": f"{f.message} (location: {f.location})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": f.location,
                                "kind": f.category,
                            }
                        ],
                    }
                ],
                "properties": {
                    "oldValue": f.old_value,
                    "newValue": f.new_value,
                    "remediation": f.remediation,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeOpenAPIContractDiff",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "semverBump": report.semver_bump,
                    "recommendedVersion": report.recommended_version,
                    "breakingCount": report.breaking_count,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openapi_contract_diff",
        description="Offline OpenAPI 3.1 breaking-change analyzer and CI/CD governance gate.",
    )
    parser.add_argument("base", help="Path to the baseline (released) OpenAPI JSON/YAML spec.")
    parser.add_argument("target", help="Path to the candidate (new) OpenAPI JSON/YAML spec.")
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "sarif"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional output file path; prints to stdout if omitted.",
    )
    parser.add_argument(
        "--strict-governance",
        action="store_true",
        help="Exit with code 2 if any governance warnings (e.g., missing x-sunset) are present.",
    )
    parser.add_argument(
        "--reference-date",
        default="",
        help="Override reference date (YYYY-MM-DD) for deterministic x-sunset policy checks.",
    )
    parser.add_argument(
        "--min-sunset-days",
        type=int,
        default=30,
        help="Minimum grace window in days required for deprecated x-sunset dates (default: 30).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        base_doc = load_openapi_document(args.base)
        target_doc = load_openapi_document(args.target)
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: Failed to load OpenAPI specifications: {exc}", file=sys.stderr)
        return 3

    ref_date: datetime.date | None = None
    if args.reference_date:
        ref_date = _parse_iso_date(args.reference_date)
        if ref_date is None:
            print(f"ERROR: Invalid --reference-date value: {args.reference_date}", file=sys.stderr)
            return 3

    engine = OpenAPIContractDiffEngine(
        reference_date=ref_date,
        min_sunset_days=args.min_sunset_days,
    )
    report = engine.compare(base_doc, target_doc)

    if args.format == "json":
        rendered = render_json_report(report)
    elif args.format == "sarif":
        rendered = render_sarif_2_1_0(report, target_uri=Path(args.target).name)
    else:
        rendered = render_markdown_pr_summary(report)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if report.breaking_count > 0:
        return 1
    if args.strict_governance and report.warning_count > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
