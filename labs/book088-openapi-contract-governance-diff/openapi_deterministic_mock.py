#!/usr/bin/env python3
"""OpenAPI 3.1 Deterministic Payload Synthesizer & Zero-Dependency Mock Server.

Zero-dependency Python 3.11+ implementation providing:
- SHA-256 counter-mode deterministic PRNG (bit-exact across Python versions & OSes)
- JSON Schema 2020-12 payload synthesizer (type, format, enum, bounds, items, oneOf/anyOf, examples)
- Recursive contract validator for query/header/path parameters and JSON request/response bodies
- RFC 9457 application/problem+json structured error responder
- RFC 8594 Sunset & Deprecation response header injection
- In-process ContractMockRouter (callable directly without sockets in unit tests)
- Standard-library ThreadingHTTPServer wrapper and CLI entrypoint
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

try:
    from openapi_contract_diff import (
        HTTP_METHODS,
        JsonPointerResolver,
        extract_schema_types,
        load_openapi_document,
        merge_all_of,
    )
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from openapi_contract_diff import (
        HTTP_METHODS,
        JsonPointerResolver,
        extract_schema_types,
        load_openapi_document,
        merge_all_of,
    )

__all__ = [
    "Sha256DeterministicPRNG",
    "ValidationIssue",
    "SchemaValidator",
    "DeterministicSchemaSynthesizer",
    "MockRequest",
    "MockResponse",
    "CompiledRoute",
    "ContractMockRouter",
    "build_rfc9457_problem",
    "create_mock_http_server",
    "main",
]


class Sha256DeterministicPRNG:
    """Platform-independent deterministic PRNG driven by SHA-256 counter mode."""

    def __init__(self, seed: str | int = "openapi-seed-v1") -> None:
        self._seed_bytes = str(seed).encode("utf-8")
        self._counter = 0

    def next_bytes(self, count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining > 0:
            counter_bytes = self._counter.to_bytes(8, "big")
            digest = hashlib.sha256(self._seed_bytes + b":" + counter_bytes).digest()
            self._counter += 1
            take = min(remaining, len(digest))
            chunks.append(digest[:take])
            remaining -= take
        return b"".join(chunks)

    def next_uint64(self) -> int:
        return int.from_bytes(self.next_bytes(8), "big")

    def randint(self, low: int, high: int) -> int:
        if low > high:
            low, high = high, low
        span = high - low + 1
        return low + (self.next_uint64() % span)

    def uniform(self, low: float, high: float) -> float:
        if low > high:
            low, high = high, low
        ratio = (self.next_uint64() & ((1 << 53) - 1)) / float(1 << 53)
        return round(low + ratio * (high - low), 4)

    def choice(self, items: list[Any]) -> Any:
        if not items:
            raise ValueError("Cannot choose from an empty sequence.")
        return items[self.next_uint64() % len(items)]

    def next_bool(self) -> bool:
        return (self.next_uint64() & 1) == 1

    def next_uuid_v4(self) -> str:
        raw = bytearray(self.next_bytes(16))
        raw[6] = (raw[6] & 0x0F) | 0x40  # Version 4
        raw[8] = (raw[8] & 0x3F) | 0x80  # RFC 4122 variant
        hx = raw.hex()
        return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


@dataclass(slots=True)
class ValidationIssue:
    """Single contract validation failure formatted for RFC 9457 error details."""

    pointer: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "pointer": self.pointer,
            "code": self.code,
            "message": self.message,
        }


class SchemaValidator:
    """Zero-dependency JSON Schema 2020-12 contract validator for HTTP payloads."""

    EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    UUID_RE = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    IPV4_RE = re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
    )

    def validate(
        self,
        instance: Any,
        raw_schema: dict[str, Any],
        pointer: str = "",
    ) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        self._validate_node(instance, raw_schema, pointer or "$", issues)
        return issues

    @staticmethod
    def _matches_type(value: Any, schema_type: str) -> bool:
        if schema_type == "null":
            return value is None
        if schema_type == "boolean":
            return isinstance(value, bool)
        if schema_type == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if schema_type == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if schema_type == "string":
            return isinstance(value, str)
        if schema_type == "array":
            return isinstance(value, list)
        if schema_type == "object":
            return isinstance(value, dict)
        return True

    def _validate_node(
        self,
        value: Any,
        raw_schema: dict[str, Any],
        pointer: str,
        issues: list[ValidationIssue],
    ) -> None:
        if not isinstance(raw_schema, dict) or "x-circular-ref" in raw_schema:
            return
        schema = merge_all_of(raw_schema)

        # Union composition: oneOf / anyOf
        if isinstance(schema.get("oneOf"), list):
            branch_matches = 0
            for branch in schema["oneOf"]:
                if isinstance(branch, dict) and not self.validate(value, branch, pointer):
                    branch_matches += 1
            if branch_matches != 1:
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="one_of_mismatch",
                        message=f"Value matched {branch_matches} oneOf branches (expected exactly 1).",
                    )
                )
            return

        if isinstance(schema.get("anyOf"), list):
            any_ok = any(
                isinstance(branch, dict) and not self.validate(value, branch, pointer)
                for branch in schema["anyOf"]
            )
            if not any_ok:
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="any_of_mismatch",
                        message="Value did not satisfy any branch in anyOf.",
                    )
                )
            return

        # Const / Enum checks
        if "const" in schema and value != schema["const"]:
            issues.append(
                ValidationIssue(
                    pointer=pointer,
                    code="const_mismatch",
                    message=f"Expected constant value {schema['const']!r}, got {value!r}.",
                )
            )
            return

        if isinstance(schema.get("enum"), list) and value not in schema["enum"]:
            issues.append(
                ValidationIssue(
                    pointer=pointer,
                    code="enum_violation",
                    message=f"Value {value!r} is not in allowed enum {schema['enum']!r}.",
                )
            )
            return

        # Type checks
        allowed_types = extract_schema_types(schema)
        if allowed_types:
            if not any(self._matches_type(value, t) for t in allowed_types):
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="type_mismatch",
                        message=f"Expected type in {sorted(allowed_types)}, got {type(value).__name__}.",
                    )
                )
                return

        if value is None:
            return

        # String rules
        if isinstance(value, str):
            min_len = schema.get("minLength")
            max_len = schema.get("maxLength")
            if isinstance(min_len, int) and len(value) < min_len:
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="min_length",
                        message=f"String length {len(value)} is less than minLength {min_len}.",
                    )
                )
            if isinstance(max_len, int) and len(value) > max_len:
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="max_length",
                        message=f"String length {len(value)} exceeds maxLength {max_len}.",
                    )
                )
            pattern = schema.get("pattern")
            if isinstance(pattern, str) and not re.search(pattern, value):
                issues.append(
                    ValidationIssue(
                        pointer=pointer,
                        code="pattern_mismatch",
                        message=f"String {value!r} does not match pattern {pattern!r}.",
                    )
                )
            fmt = schema.get("format")
            if fmt == "email" and not self.EMAIL_RE.match(value):
                issues.append(ValidationIssue(pointer, "format_email", f"Invalid email format: {value!r}."))
            elif fmt == "uuid" and not self.UUID_RE.match(value):
                issues.append(ValidationIssue(pointer, "format_uuid", f"Invalid UUID format: {value!r}."))
            elif fmt == "ipv4" and not self.IPV4_RE.match(value):
                issues.append(ValidationIssue(pointer, "format_ipv4", f"Invalid IPv4 address: {value!r}."))
            elif fmt == "uri" and not (value.startswith("http://") or value.startswith("https://")):
                issues.append(ValidationIssue(pointer, "format_uri", f"Invalid URI format: {value!r}."))

        # Numeric rules
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = schema.get("minimum")
            maximum = schema.get("maximum")
            ex_min = schema.get("exclusiveMinimum")
            ex_max = schema.get("exclusiveMaximum")
            if isinstance(minimum, (int, float)) and value < minimum:
                issues.append(ValidationIssue(pointer, "minimum", f"Value {value} is below minimum {minimum}."))
            if isinstance(maximum, (int, float)) and value > maximum:
                issues.append(ValidationIssue(pointer, "maximum", f"Value {value} exceeds maximum {maximum}."))
            if isinstance(ex_min, (int, float)) and value <= ex_min:
                issues.append(
                    ValidationIssue(pointer, "exclusive_minimum", f"Value {value} must be > {ex_min}.")
                )
            if isinstance(ex_max, (int, float)) and value >= ex_max:
                issues.append(
                    ValidationIssue(pointer, "exclusive_maximum", f"Value {value} must be < {ex_max}.")
                )

        # Array rules
        elif isinstance(value, list):
            min_items = schema.get("minItems")
            max_items = schema.get("maxItems")
            if isinstance(min_items, int) and len(value) < min_items:
                issues.append(
                    ValidationIssue(pointer, "min_items", f"Array length {len(value)} < minItems {min_items}.")
                )
            if isinstance(max_items, int) and len(value) > max_items:
                issues.append(
                    ValidationIssue(pointer, "max_items", f"Array length {len(value)} > maxItems {max_items}.")
                )
            item_schema = schema.get("items")
            if isinstance(item_schema, dict):
                for idx, elem in enumerate(value):
                    self._validate_node(elem, item_schema, f"{pointer}/{idx}", issues)

        # Object rules
        elif isinstance(value, dict):
            props = schema.get("properties", {}) if isinstance(schema.get("properties"), dict) else {}
            required = schema.get("required", []) if isinstance(schema.get("required"), list) else []
            for req_key in required:
                if req_key not in value:
                    issues.append(
                        ValidationIssue(
                            pointer=f"{pointer}/{req_key}",
                            code="required_property_missing",
                            message=f"Required property '{req_key}' is missing.",
                        )
                    )
            if schema.get("additionalProperties") is False:
                for extra_key in sorted(set(value.keys()) - set(props.keys())):
                    issues.append(
                        ValidationIssue(
                            pointer=f"{pointer}/{extra_key}",
                            code="additional_property_forbidden",
                            message=f"Additional property '{extra_key}' is not allowed.",
                        )
                    )
            for key, sub_val in value.items():
                if key in props and isinstance(props[key], dict):
                    self._validate_node(sub_val, props[key], f"{pointer}/{key}", issues)


class DeterministicSchemaSynthesizer:
    """Seeded JSON Schema 2020-12 payload generator for reproducible contract mocks."""

    ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

    def __init__(
        self,
        seed: str | int = "laabe-openapi-mock",
        prefer_examples: bool = True,
        max_depth: int = 8,
    ) -> None:
        self.base_seed = str(seed)
        self.prefer_examples = prefer_examples
        self.max_depth = max_depth

    def synthesize(
        self,
        raw_schema: dict[str, Any],
        context_key: str = "root",
    ) -> Any:
        prng = Sha256DeterministicPRNG(f"{self.base_seed}::{context_key}")
        return self._generate(raw_schema, prng, depth=0)

    def _generate(
        self,
        raw_schema: dict[str, Any],
        prng: Sha256DeterministicPRNG,
        depth: int,
    ) -> Any:
        if not isinstance(raw_schema, dict):
            return None
        if "x-circular-ref" in raw_schema or depth > self.max_depth:
            return None

        schema = merge_all_of(raw_schema)

        # Prefer explicit examples when configured
        if self.prefer_examples:
            if "example" in schema:
                return schema["example"]
            examples = schema.get("examples")
            if isinstance(examples, list) and examples:
                return examples[0]

        if "const" in schema:
            return schema["const"]

        if isinstance(schema.get("enum"), list) and schema["enum"]:
            return prng.choice(schema["enum"])

        for union_kw in ("oneOf", "anyOf"):
            variants = schema.get(union_kw)
            if isinstance(variants, list) and variants:
                chosen = prng.choice([v for v in variants if isinstance(v, dict)])
                return self._generate(chosen, prng, depth + 1)

        if "default" in schema:
            return schema["default"]

        types = sorted(extract_schema_types(schema))
        if not types:
            if "properties" in schema:
                chosen_type = "object"
            elif "items" in schema:
                chosen_type = "array"
            else:
                chosen_type = "string"
        else:
            non_null = [t for t in types if t != "null"]
            chosen_type = non_null[0] if non_null else "null"

        if chosen_type == "null":
            return None
        if chosen_type == "boolean":
            return prng.next_bool()
        if chosen_type == "integer":
            return self._gen_integer(schema, prng)
        if chosen_type == "number":
            return self._gen_number(schema, prng)
        if chosen_type == "string":
            return self._gen_string(schema, prng)
        if chosen_type == "array":
            return self._gen_array(schema, prng, depth)
        if chosen_type == "object":
            return self._gen_object(schema, prng, depth)
        return None

    def _gen_integer(self, schema: dict[str, Any], prng: Sha256DeterministicPRNG) -> int:
        low = schema.get("minimum")
        if "exclusiveMinimum" in schema:
            low = int(schema["exclusiveMinimum"]) + 1
        high = schema.get("maximum")
        if "exclusiveMaximum" in schema:
            high = int(schema["exclusiveMaximum"]) - 1
        lo_int = int(low) if low is not None else 1
        hi_int = int(high) if high is not None else max(lo_int + 100, 1000)
        return prng.randint(lo_int, hi_int)

    def _gen_number(self, schema: dict[str, Any], prng: Sha256DeterministicPRNG) -> float:
        low = schema.get("minimum")
        if "exclusiveMinimum" in schema:
            low = float(schema["exclusiveMinimum"]) + 0.01
        high = schema.get("maximum")
        if "exclusiveMaximum" in schema:
            high = float(schema["exclusiveMaximum"]) - 0.01
        lo_f = float(low) if low is not None else 0.5
        hi_f = float(high) if high is not None else max(lo_f + 100.0, 500.0)
        return prng.uniform(lo_f, hi_f)

    def _gen_string(self, schema: dict[str, Any], prng: Sha256DeterministicPRNG) -> str:
        fmt = schema.get("format")
        if fmt == "uuid":
            return prng.next_uuid_v4()
        if fmt == "email":
            user = "".join(self.ALPHABET[prng.next_uint64() % len(self.ALPHABET)] for _ in range(8))
            return f"{user}@example.org"
        if fmt == "date-time":
            day_offset = prng.randint(0, 364)
            sec_offset = prng.randint(0, 86399)
            base_dt = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
            dt = base_dt + datetime.timedelta(days=day_offset, seconds=sec_offset)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if fmt == "date":
            day_offset = prng.randint(0, 364)
            dt = datetime.date(2026, 1, 1) + datetime.timedelta(days=day_offset)
            return dt.isoformat()
        if fmt == "uri":
            slug = "".join(self.ALPHABET[prng.next_uint64() % len(self.ALPHABET)] for _ in range(8))
            return f"https://api.example.org/resources/{slug}"
        if fmt == "ipv4":
            o1 = prng.randint(10, 223)
            o2 = prng.randint(0, 255)
            o3 = prng.randint(0, 255)
            o4 = prng.randint(1, 254)
            return f"{o1}.{o2}.{o3}.{o4}"
        if fmt == "hostname":
            host = "".join(self.ALPHABET[prng.next_uint64() % 26] for _ in range(6))
            return f"{host}.example.org"

        min_len = int(schema.get("minLength", 6))
        max_len = int(schema.get("maxLength", max(min_len + 8, 16)))
        target_len = prng.randint(min_len, max(min_len, min(max_len, min_len + 16)))
        return "".join(self.ALPHABET[prng.next_uint64() % len(self.ALPHABET)] for _ in range(target_len))

    def _gen_array(
        self,
        schema: dict[str, Any],
        prng: Sha256DeterministicPRNG,
        depth: int,
    ) -> list[Any]:
        min_items = int(schema.get("minItems", 1))
        max_items = int(schema.get("maxItems", max(min_items + 2, 3)))
        count = prng.randint(min_items, max(min_items, min(max_items, min_items + 3)))
        item_schema = schema.get("items")
        if not isinstance(item_schema, dict):
            return [f"item-{i}" for i in range(count)]
        return [self._generate(item_schema, prng, depth + 1) for _ in range(count)]

    def _gen_object(
        self,
        schema: dict[str, Any],
        prng: Sha256DeterministicPRNG,
        depth: int,
    ) -> dict[str, Any]:
        props = schema.get("properties", {}) if isinstance(schema.get("properties"), dict) else {}
        result: dict[str, Any] = {}
        for prop_name in sorted(props.keys()):
            prop_schema = props[prop_name]
            if isinstance(prop_schema, dict):
                result[prop_name] = self._generate(prop_schema, prng, depth + 1)
        return result


def build_rfc9457_problem(
    status: int,
    title: str,
    detail: str,
    instance: str,
    problem_type: str = "about:blank",
    errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Construct an RFC 9457 Problem Details payload."""
    body: dict[str, Any] = {
        "type": problem_type,
        "title": title,
        "status": status,
        "detail": detail,
        "instance": instance,
    }
    if errors:
        body["errors"] = errors
    return body


@dataclass(slots=True)
class MockRequest:
    method: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


@dataclass(slots=True)
class MockResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None


@dataclass(slots=True)
class CompiledRoute:
    template: str
    regex: re.Pattern[str]
    param_names: list[str]
    static_segment_count: int
    methods: dict[str, dict[str, Any]]
    path_parameters: list[dict[str, Any]]


def _coerce_param_value(raw: str, schema: dict[str, Any]) -> Any:
    types = extract_schema_types(schema)
    if "integer" in types:
        try:
            return int(raw)
        except ValueError:
            return raw
    if "number" in types:
        try:
            return float(raw)
        except ValueError:
            return raw
    if "boolean" in types:
        lowered = raw.lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return raw


def _format_rfc8594_sunset(sunset_iso: str) -> str | None:
    text = sunset_iso.strip()
    if "T" in text:
        text = text.split("T", 1)[0]
    try:
        dt = datetime.datetime.fromisoformat(text).replace(
            hour=23, minute=59, second=59, tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return None
    return dt.strftime("%a, %d %b %Y %H:%M:%S GMT")


class ContractMockRouter:
    """In-process OpenAPI 3.1 contract validator and deterministic mock responder."""

    def __init__(
        self,
        document: dict[str, Any],
        seed: str | int = "laabe-openapi-mock",
        prefer_examples: bool = True,
    ) -> None:
        self.resolver = JsonPointerResolver(document)
        self.spec = self.resolver.dereference(document)
        self.synthesizer = DeterministicSchemaSynthesizer(
            seed=seed,
            prefer_examples=prefer_examples,
        )
        self.validator = SchemaValidator()
        self.routes: list[CompiledRoute] = self._compile_routes()

    def _compile_routes(self) -> list[CompiledRoute]:
        compiled: list[CompiledRoute] = []
        paths = self.spec.get("paths", {}) or {}
        for template, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            param_names: list[str] = []
            parts: list[str] = []
            static_count = 0
            for seg in template.split("/"):
                if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
                    name = seg[1:-1]
                    param_names.append(name)
                    parts.append(f"(?P<{re.escape(name)}>[^/]+)")
                else:
                    if seg:
                        static_count += 1
                    parts.append(re.escape(seg))
            pattern = re.compile("^" + "/".join(parts) + "$")
            methods = {
                m: path_item[m]
                for m in HTTP_METHODS
                if isinstance(path_item.get(m), dict)
            }
            compiled.append(
                CompiledRoute(
                    template=template,
                    regex=pattern,
                    param_names=param_names,
                    static_segment_count=static_count,
                    methods=methods,
                    path_parameters=path_item.get("parameters", []) or [],
                )
            )
        # Prioritize concrete static segments before parameterized templates
        compiled.sort(key=lambda r: (-r.static_segment_count, len(r.param_names), r.template))
        return compiled

    def _problem_response(
        self,
        status: int,
        title: str,
        detail: str,
        instance: str,
        problem_type: str,
        errors: list[ValidationIssue] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> MockResponse:
        payload = build_rfc9457_problem(
            status=status,
            title=title,
            detail=detail,
            instance=instance,
            problem_type=problem_type,
            errors=[e.to_dict() for e in errors] if errors else None,
        )
        headers = {"Content-Type": "application/problem+json; charset=utf-8"}
        if extra_headers:
            headers.update(extra_headers)
        return MockResponse(
            status=status,
            headers=headers,
            body=json.dumps(payload, indent=2).encode("utf-8"),
        )

    def handle_request(self, request: MockRequest) -> MockResponse:
        method = request.method.lower()
        normalized_headers = {k.lower(): v for k, v in request.headers.items()}

        matched_route: CompiledRoute | None = None
        path_values: dict[str, str] = {}
        for route in self.routes:
            match = route.regex.match(request.path)
            if match:
                matched_route = route
                path_values = match.groupdict()
                break

        if matched_route is None:
            return self._problem_response(
                status=404,
                title="Not Found",
                detail=f"No OpenAPI path template matches '{request.path}'.",
                instance=request.path,
                problem_type="https://api.example.org/problems/route-not-found",
            )

        if method not in matched_route.methods:
            allowed = ", ".join(m.upper() for m in sorted(matched_route.methods))
            return self._problem_response(
                status=405,
                title="Method Not Allowed",
                detail=f"Method {method.upper()} is not defined for '{matched_route.template}'.",
                instance=request.path,
                problem_type="https://api.example.org/problems/method-not-allowed",
                extra_headers={"Allow": allowed},
            )

        operation = matched_route.methods[method]

        # 1. Validate parameters (path, query, header)
        param_issues = self._validate_parameters(
            matched_route.path_parameters,
            operation.get("parameters", []) or [],
            path_values,
            request.query,
            normalized_headers,
        )
        if param_issues:
            return self._problem_response(
                status=400,
                title="Invalid Request Parameters",
                detail="One or more request parameters violated the OpenAPI 3.1 contract.",
                instance=request.path,
                problem_type="https://api.example.org/problems/invalid-parameters",
                errors=param_issues,
            )

        # 2. Validate requestBody
        req_body_spec = operation.get("requestBody")
        if isinstance(req_body_spec, dict):
            body_err = self._validate_request_body(
                req_body_spec,
                normalized_headers,
                request.body,
                request.path,
            )
            if body_err is not None:
                return body_err

        # 3. Synthesize deterministic response for preferred 2xx status
        responses = operation.get("responses", {}) or {}
        selected_code, response_spec = self._select_success_response(responses)
        resp_headers: dict[str, str] = {
            "X-OpenAPI-Mock-Route": matched_route.template,
            "X-OpenAPI-Mock-Deterministic": "sha256-v1",
        }
        if operation.get("deprecated") is True:
            resp_headers["Deprecation"] = "true"
            if isinstance(operation.get("x-sunset"), str):
                sunset_http = _format_rfc8594_sunset(operation["x-sunset"])
                if sunset_http:
                    resp_headers["Sunset"] = sunset_http

        content = (response_spec or {}).get("content", {}) or {}
        if selected_code == 204 or not content:
            return MockResponse(status=selected_code, headers=resp_headers, body=b"")

        media_type = "application/json" if "application/json" in content else next(iter(content))
        mt_spec = content[media_type] or {}
        resp_headers["Content-Type"] = f"{media_type}; charset=utf-8"

        if "example" in mt_spec:
            payload = mt_spec["example"]
        else:
            schema = mt_spec.get("schema", {}) or {}
            context_key = f"{method}:{matched_route.template}:{selected_code}:{request.path}"
            payload = self.synthesizer.synthesize(schema, context_key=context_key)

        body_bytes = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        return MockResponse(status=selected_code, headers=resp_headers, body=body_bytes)

    def _validate_parameters(
        self,
        path_params: list[dict[str, Any]],
        op_params: list[dict[str, Any]],
        path_values: dict[str, str],
        query: dict[str, list[str]],
        headers: dict[str, str],
    ) -> list[ValidationIssue]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for p in path_params + op_params:
            if isinstance(p, dict) and "name" in p and "in" in p:
                merged[(str(p["name"]), str(p["in"]))] = p

        issues: list[ValidationIssue] = []
        for (name, loc), spec in merged.items():
            required = bool(spec.get("required", loc == "path"))
            schema = spec.get("schema", {}) or {}
            raw_val: str | None = None
            if loc == "path":
                raw_val = path_values.get(name)
            elif loc == "query":
                vals = query.get(name)
                raw_val = vals[0] if vals else None
            elif loc == "header":
                raw_val = headers.get(name.lower())

            if raw_val is None:
                if required:
                    issues.append(
                        ValidationIssue(
                            pointer=f"{loc}.{name}",
                            code="missing_required_parameter",
                            message=f"Required {loc} parameter '{name}' is missing.",
                        )
                    )
                continue

            coerced = _coerce_param_value(raw_val, schema)
            issues.extend(self.validator.validate(coerced, schema, pointer=f"{loc}.{name}"))
        return issues

    def _validate_request_body(
        self,
        req_body_spec: dict[str, Any],
        headers: dict[str, str],
        body: bytes,
        instance: str,
    ) -> MockResponse | None:
        required = bool(req_body_spec.get("required", False))
        if not body:
            if required:
                return self._problem_response(
                    status=400,
                    title="Missing Request Body",
                    detail="A request body is required by the OpenAPI specification.",
                    instance=instance,
                    problem_type="https://api.example.org/problems/missing-body",
                )
            return None

        content = req_body_spec.get("content", {}) or {}
        raw_ct = headers.get("content-type", "")
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        lowered_content = {k.lower(): v for k, v in content.items()}

        if content and media_type not in lowered_content:
            return self._problem_response(
                status=415,
                title="Unsupported Media Type",
                detail=f"Content-Type '{media_type or '(missing)'}' is not allowed; expected one of {sorted(lowered_content)}.",
                instance=instance,
                problem_type="https://api.example.org/problems/unsupported-media-type",
            )

        mt_spec = lowered_content.get(media_type, {}) or {}
        if media_type.endswith("json"):
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return self._problem_response(
                    status=400,
                    title="Malformed JSON Payload",
                    detail=f"Request body could not be parsed as JSON: {exc}",
                    instance=instance,
                    problem_type="https://api.example.org/problems/malformed-json",
                )
            schema = mt_spec.get("schema", {}) or {}
            issues = self.validator.validate(parsed, schema, pointer="$")
            if issues:
                return self._problem_response(
                    status=422,
                    title="Contract Validation Failed",
                    detail="Request payload failed JSON Schema 2020-12 contract validation.",
                    instance=instance,
                    problem_type="https://api.example.org/problems/schema-validation-failed",
                    errors=issues,
                )
        return None

    @staticmethod
    def _select_success_response(responses: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        numeric_codes = []
        for code_str, resp in responses.items():
            if str(code_str).isdigit():
                code_int = int(code_str)
                numeric_codes.append((code_int, resp if isinstance(resp, dict) else {}))
        two_xx = sorted([pair for pair in numeric_codes if 200 <= pair[0] < 300], key=lambda x: x[0])
        if two_xx:
            return two_xx[0]
        if numeric_codes:
            return sorted(numeric_codes, key=lambda x: x[0])[0]
        if "default" in responses and isinstance(responses["default"], dict):
            return 200, responses["default"]
        return 200, {}


def create_mock_http_server(
    router: ContractMockRouter,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    """Create a standard-library ThreadingHTTPServer backed by ContractMockRouter."""

    class OpenAPIMockHandler(BaseHTTPRequestHandler):
        def _dispatch(self) -> None:
            parsed = urlsplit(self.path)
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_len) if content_len > 0 else b""
            req = MockRequest(
                method=self.command,
                path=parsed.path,
                query=parse_qs(parsed.query, keep_blank_values=True),
                headers={k: v for k, v in self.headers.items()},
                body=body,
            )
            resp = router.handle_request(req)
            self.send_response(resp.status)
            for h_key, h_val in resp.headers.items():
                self.send_header(h_key, h_val)
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            if resp.body and self.command != "HEAD":
                self.wfile.write(resp.body)

        def do_GET(self) -> None:
            self._dispatch()

        def do_POST(self) -> None:
            self._dispatch()

        def do_PUT(self) -> None:
            self._dispatch()

        def do_PATCH(self) -> None:
            self._dispatch()

        def do_DELETE(self) -> None:
            self._dispatch()

        def do_OPTIONS(self) -> None:
            self._dispatch()

        def do_HEAD(self) -> None:
            self._dispatch()

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), OpenAPIMockHandler)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openapi_deterministic_mock",
        description="Deterministic OpenAPI 3.1 contract mock server and payload synthesizer.",
    )
    parser.add_argument("spec", help="Path to the OpenAPI 3.1 JSON or YAML contract.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088).")
    parser.add_argument(
        "--seed",
        default="laabe-openapi-mock",
        help="Deterministic SHA-256 PRNG seed string.",
    )
    parser.add_argument(
        "--ignore-examples",
        action="store_true",
        help="Synthesize payloads from schema constraints even when examples are present.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    doc = load_openapi_document(args.spec)
    router = ContractMockRouter(
        doc,
        seed=args.seed,
        prefer_examples=not args.ignore_examples,
    )
    server = create_mock_http_server(router, host=args.host, port=args.port)
    actual_host, actual_port = server.server_address[:2]
    print(f"Serving deterministic OpenAPI mock on http://{actual_host}:{actual_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
