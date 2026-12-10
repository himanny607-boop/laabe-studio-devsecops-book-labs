#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Zero-Dependency GraphQL Lexer, Recursive-Descent AST Parser & Zero-Trust Auditor.

Implements a complete pure-Python GraphQL tokenizer and recursive-descent parser
for both GraphQL SDL (Schema Definition Language) and Executable Query Documents
(queries, mutations, subscriptions, fragments, inline fragments, directives,
variables, nested object/list arguments, block strings).

Audits 27 deterministic zero-trust and DoS-defense rules (GQL-001 .. GQL-027),
including cross-document SDL + Query correlation, and exports JSON, Markdown,
and OASIS SARIF 2.1.0 reports.

Part of Book142: Multi-Cloud IAM Drift & GraphQL Zero-Trust Engineering Handbook
Companion to LS-70 (GraphQLRateGuard Pro) & tool_125.
Pure Python 3.11+ standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from multicloud_iam_drift_auditor import (
    AuditReport,
    Finding,
    RuleSpec,
    SEVERITY_RANK,
    report_to_markdown,
    report_to_sarif,
)

GQL_TOOL_NAME = "GraphQLZeroTrustASTAuditor"
GQL_TOOL_VERSION = "1.42.0"

GQL_RULE_CATALOG: Dict[str, RuleSpec] = {
    "GQL-001": RuleSpec(
        "GQL-001",
        "GraphQL Query Exceeds Maximum Selection Depth (Depth Bomb)",
        "CRITICAL",
        "graphql",
        "Query-DoS",
        "Enforce strict AST depth limits (<=6) at the GraphQL gateway and reject deeply nested selections.",
    ),
    "GQL-002": RuleSpec(
        "GQL-002",
        "Cyclic Fragment Spread Detected in Executable Document",
        "CRITICAL",
        "graphql",
        "Query-DoS",
        "Reject documents whose fragment spread dependency graph contains any cycle prior to execution.",
    ),
    "GQL-003": RuleSpec(
        "GQL-003",
        "GraphQL Alias Batching Amplification Exceeds Threshold",
        "HIGH",
        "graphql",
        "Query-DoS",
        "Cap per-document alias counts (<=10) and charge cost per aliased field resolution.",
    ),
    "GQL-004": RuleSpec(
        "GQL-004",
        "Multiplicative GraphQL Query Complexity Exceeds Budget",
        "CRITICAL",
        "graphql",
        "Query-DoS",
        "Enforce static AST cost calculation multiplying nested list limits and reject queries above budget.",
    ),
    "GQL-005": RuleSpec(
        "GQL-005",
        "Excessive Duplicate Field Selections / Field Batching Overload",
        "HIGH",
        "graphql",
        "Query-DoS",
        "Deduplicate or cap repeated root/nested field selections to block CPU-exhaustion batching.",
    ),
    "GQL-006": RuleSpec(
        "GQL-006",
        "GraphQL Directive Overload or Repeated Directive Abuse",
        "HIGH",
        "graphql",
        "Query-DoS",
        "Cap total directives per document and reject repeated non-repeatable directives on a single node.",
    ),
    "GQL-007": RuleSpec(
        "GQL-007",
        "GraphQL Introspection Query (__schema / __type) Requested",
        "HIGH",
        "graphql",
        "Information-Disclosure",
        "Disable __schema and __type introspection in production gateways for untrusted clients.",
    ),
    "GQL-008": RuleSpec(
        "GQL-008",
        "Excessive or Invalid Pagination Limit Argument in Query",
        "HIGH",
        "graphql",
        "Query-DoS",
        "Clamp pagination arguments (first/last/limit/take) to safe positive bounds (e.g., 1..100).",
    ),
    "GQL-009": RuleSpec(
        "GQL-009",
        "Excessive Inline Fragment Nesting or Fragment Count",
        "MEDIUM",
        "graphql",
        "Query-DoS",
        "Limit inline fragment nesting depth (<=3) and total inline fragments per query.",
    ),
    "GQL-010": RuleSpec(
        "GQL-010",
        "Deeply Nested Input Object or List Argument Structure",
        "MEDIUM",
        "graphql",
        "Query-DoS",
        "Cap input argument object/list nesting depth (<=4) to prevent parser/deserializer amplification.",
    ),
    "GQL-011": RuleSpec(
        "GQL-011",
        "Batched Multi-Mutation Replay Detected in Single Operation",
        "HIGH",
        "graphql",
        "Abuse-Prevention",
        "Restrict sensitive mutations to a single root mutation per request or apply per-alias rate limiting.",
    ),
    "GQL-012": RuleSpec(
        "GQL-012",
        "Unconstrained GraphQL Subscription Lacking Filter Arguments or Over-Nested",
        "MEDIUM",
        "graphql",
        "Query-DoS",
        "Require scoped filter arguments and shallow selection sets on all GraphQL subscriptions.",
    ),
    "GQL-013": RuleSpec(
        "GQL-013",
        "Sensitive SDL Query Field Missing @auth / @requireAuth / @requireScope Directive",
        "HIGH",
        "graphql-sdl",
        "Schema-AuthZ",
        "Annotate sensitive Query fields with explicit @auth or @requireScope directives enforced by default-deny.",
    ),
    "GQL-014": RuleSpec(
        "GQL-014",
        "SDL Mutation Field Missing @auth / @requireAuth / @requireScope Directive",
        "CRITICAL",
        "graphql-sdl",
        "Schema-AuthZ",
        "Require explicit authentication and scope directives on every state-changing Mutation field.",
    ),
    "GQL-015": RuleSpec(
        "GQL-015",
        "SDL Subscription Field Missing @auth / @requireAuth Directive",
        "HIGH",
        "graphql-sdl",
        "Schema-AuthZ",
        "Enforce @auth on all Subscription fields to prevent unauthorized real-time event streaming.",
    ),
    "GQL-016": RuleSpec(
        "GQL-016",
        "List-Returning SDL Query/Mutation Field Missing @rateLimit or @cost Directive",
        "MEDIUM",
        "graphql-sdl",
        "Schema-RateLimit",
        "Attach @rateLimit or @cost directives to collection-returning fields to bound gateway fanout.",
    ),
    "GQL-017": RuleSpec(
        "GQL-017",
        "Unbounded List-Returning SDL Field Lacks Pagination Argument",
        "HIGH",
        "graphql-sdl",
        "Schema-DoS",
        "Require cursor or limit pagination arguments (first/limit/pageSize) on list-returning root fields.",
    ),
    "GQL-018": RuleSpec(
        "GQL-018",
        "Sensitive PII or Secret Field Exposed in SDL Without @sensitive/@redact/@auth",
        "CRITICAL",
        "graphql-sdl",
        "Data-Exposure",
        "Remove credential fields from public types or guard PII fields with @sensitive/@redact/@auth.",
    ),
    "GQL-019": RuleSpec(
        "GQL-019",
        "IDOR-Prone ID Lookup/Mutation Field Missing Ownership or Tenant Directive",
        "HIGH",
        "graphql-sdl",
        "IDOR-Defense",
        "Annotate ID-based lookups and updates with @owner, @tenantScope, or @policy directives.",
    ),
    "GQL-020": RuleSpec(
        "GQL-020",
        "Unstructured Arbitrary Scalar (JSON/Any/Object) Used in Schema Field",
        "MEDIUM",
        "graphql-sdl",
        "Schema-Validation",
        "Replace untyped JSON/Any scalars with strongly typed GraphQL input/object types.",
    ),
    "GQL-021": RuleSpec(
        "GQL-021",
        "Deprecated Auth/Admin Field Still Exposed in Production SDL",
        "LOW",
        "graphql-sdl",
        "Attack-Surface",
        "Remove @deprecated legacy auth or admin fields promptly after migration windows expire.",
    ),
    "GQL-022": RuleSpec(
        "GQL-022",
        "Federated Entity (@key) Exposes Sensitive/Internal Fields Without @auth Guard",
        "HIGH",
        "graphql-sdl",
        "Federation-AuthZ",
        "Enforce subgraph-level @auth guards on federated @key entity resolvers to prevent direct bypass.",
    ),
    "GQL-023": RuleSpec(
        "GQL-023",
        "Internal Debug or Diagnostic Field Exposed in GraphQL SDL",
        "HIGH",
        "graphql-sdl",
        "Information-Disclosure",
        "Strip debug*, internal*, rawSql*, and stackTrace fields from production GraphQL schemas.",
    ),
    "GQL-024": RuleSpec(
        "GQL-024",
        "Mutation Explicitly Annotated With Public / Unauthenticated Role",
        "CRITICAL",
        "graphql-sdl",
        "Schema-AuthZ",
        "Remove @public or @auth(role: PUBLIC) from privileged state-changing mutations.",
    ),
    "GQL-025": RuleSpec(
        "GQL-025",
        "Cross-Document: Executable Operation Invokes Unauthenticated SDL Mutation",
        "CRITICAL",
        "graphql-cross",
        "Cross-Layer-AuthZ",
        "Block deployment until the target SDL mutation carries @auth/@requireScope enforcement.",
    ),
    "GQL-026": RuleSpec(
        "GQL-026",
        "Cross-Document: Query Traverses Nested List-of-List SDL Edges (Resolver Explosion)",
        "CRITICAL",
        "graphql-cross",
        "Cross-Layer-DoS",
        "Introduce DataLoader batching, pagination limits, and depth/complexity caps across list edges.",
    ),
    "GQL-027": RuleSpec(
        "GQL-027",
        "Cross-Document: Query Requests Unprotected Sensitive PII/Secret Field Defined in SDL",
        "HIGH",
        "graphql-cross",
        "Cross-Layer-DLP",
        "Protect the targeted SDL field with @auth/@redact or remove it from client query allowlists.",
    ),
}


# ======================================================================
# 1. Pure-Python GraphQL Lexer (Zero Dependencies)
# ======================================================================
class GraphQLSyntaxError(ValueError):
    """Raised when GraphQL SDL or Query input contains invalid syntax."""

    def __init__(self, message: str, line: int = 1, col: int = 1) -> None:
        super().__init__(f"GraphQL syntax error at {line}:{col}: {message}")
        self.line = line
        self.col = col


@dataclass(frozen=True)
class Token:
    kind: str  # NAME, INT, FLOAT, STRING, PUNCT, SPREAD, EOF
    value: str
    line: int
    col: int


PUNCT_CHARS = set("!$&():=@[]{|}")


def lex_graphql(source: str) -> List[Token]:
    """Tokenize GraphQL SDL or executable document per GraphQL June 2018 / Oct 2021 spec."""
    tokens: List[Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    while i < n:
        ch = source[i]

        # Whitespace & insignificant commas
        if ch in (" ", "\t", ",", "\ufeff"):
            i += 1
            col += 1
            continue
        if ch == "\r":
            if i + 1 < n and source[i + 1] == "\n":
                i += 2
            else:
                i += 1
            line += 1
            col = 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue

        # Comments (# ... until EOL)
        if ch == "#":
            while i < n and source[i] not in ("\n", "\r"):
                i += 1
                col += 1
            continue

        # Spread operator ...
        if ch == ".":
            if source[i : i + 3] == "...":
                tokens.append(Token("SPREAD", "...", line, col))
                i += 3
                col += 3
                continue
            raise GraphQLSyntaxError(f"Unexpected character '.'", line, col)

        # Punctuators
        if ch in PUNCT_CHARS:
            tokens.append(Token("PUNCT", ch, line, col))
            i += 1
            col += 1
            continue

        # Block string """...""" or regular string "..."
        if ch == '"':
            start_line, start_col = line, col
            if source[i : i + 3] == '"""':
                i += 3
                col += 3
                buf: List[str] = []
                closed = False
                while i < n:
                    if source[i : i + 4] == '\\"""':
                        buf.append('"""')
                        i += 4
                        col += 4
                        continue
                    if source[i : i + 3] == '"""':
                        i += 3
                        col += 3
                        closed = True
                        break
                    c = source[i]
                    buf.append(c)
                    i += 1
                    if c == "\n":
                        line += 1
                        col = 1
                    else:
                        col += 1
                if not closed:
                    raise GraphQLSyntaxError("Unterminated block string", start_line, start_col)
                tokens.append(Token("STRING", "".join(buf), start_line, start_col))
                continue
            else:
                i += 1
                col += 1
                buf = []
                closed = False
                while i < n:
                    c = source[i]
                    if c in ("\n", "\r"):
                        raise GraphQLSyntaxError("Unterminated string literal", start_line, start_col)
                    if c == "\\":
                        if i + 1 >= n:
                            raise GraphQLSyntaxError("Unterminated escape in string", line, col)
                        nxt = source[i + 1]
                        esc_map = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                        if nxt in esc_map:
                            buf.append(esc_map[nxt])
                            i += 2
                            col += 2
                        elif nxt == "u" and i + 5 < n:
                            hex_code = source[i + 2 : i + 6]
                            try:
                                buf.append(chr(int(hex_code, 16)))
                            except ValueError as exc:
                                raise GraphQLSyntaxError(f"Invalid unicode escape \\u{hex_code}", line, col) from exc
                            i += 6
                            col += 6
                        else:
                            buf.append(nxt)
                            i += 2
                            col += 2
                        continue
                    if c == '"':
                        i += 1
                        col += 1
                        closed = True
                        break
                    buf.append(c)
                    i += 1
                    col += 1
                if not closed:
                    raise GraphQLSyntaxError("Unterminated string literal", start_line, start_col)
                tokens.append(Token("STRING", "".join(buf), start_line, start_col))
                continue

        # Numbers (Int / Float)
        if ch == "-" or ch.isdigit():
            start_col = col
            start_i = i
            is_float = False
            if ch == "-":
                i += 1
                col += 1
                if i >= n or not source[i].isdigit():
                    raise GraphQLSyntaxError("Expected digit after '-'", line, col)
            while i < n and source[i].isdigit():
                i += 1
                col += 1
            if i < n and source[i] == ".":
                is_float = True
                i += 1
                col += 1
                if i >= n or not source[i].isdigit():
                    raise GraphQLSyntaxError("Expected fractional digit after '.'", line, col)
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            if i < n and source[i] in ("e", "E"):
                is_float = True
                i += 1
                col += 1
                if i < n and source[i] in ("+", "-"):
                    i += 1
                    col += 1
                if i >= n or not source[i].isdigit():
                    raise GraphQLSyntaxError("Expected exponent digit", line, col)
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            tokens.append(Token("FLOAT" if is_float else "INT", source[start_i:i], line, start_col))
            continue

        # Names [_A-Za-z][_0-9A-Za-z]*
        if ch == "_" or ch.isalpha():
            start_col = col
            start_i = i
            while i < n and (source[i] == "_" or source[i].isalnum()):
                i += 1
                col += 1
            tokens.append(Token("NAME", source[start_i:i], line, start_col))
            continue

        raise GraphQLSyntaxError(f"Unexpected character {ch!r}", line, col)

    tokens.append(Token("EOF", "", line, col))
    return tokens


# ======================================================================
# 2. GraphQL AST Nodes (Executable + SDL)
# ======================================================================
@dataclass
class DirectiveNode:
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    line: int = 1


@dataclass
class TypeRef:
    base_name: str
    is_list: bool = False
    is_non_null: bool = False
    inner_non_null: bool = False
    nested_list_depth: int = 0
    raw: str = ""


@dataclass
class FieldSelection:
    name: str
    alias: Optional[str] = None
    arguments: Dict[str, Any] = field(default_factory=dict)
    directives: List[DirectiveNode] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)
    line: int = 1


@dataclass
class FragmentSpread:
    name: str
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class InlineFragment:
    type_condition: Optional[str] = None
    directives: List[DirectiveNode] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)
    line: int = 1


@dataclass
class OperationDefinition:
    operation: str  # query, mutation, subscription
    name: Optional[str] = None
    variables: List[Tuple[str, TypeRef]] = field(default_factory=list)
    directives: List[DirectiveNode] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)
    line: int = 1


@dataclass
class FragmentDefinition:
    name: str
    type_condition: str
    directives: List[DirectiveNode] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)
    line: int = 1


@dataclass
class InputValueDef:
    name: str
    type_ref: TypeRef
    default_value: Any = None
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class FieldDefinition:
    name: str
    arguments: List[InputValueDef] = field(default_factory=list)
    type_ref: TypeRef = field(default_factory=lambda: TypeRef("String"))
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class ObjectTypeDefinition:
    kind: str  # type, interface, input
    name: str
    interfaces: List[str] = field(default_factory=list)
    directives: List[DirectiveNode] = field(default_factory=list)
    fields: List[FieldDefinition] = field(default_factory=list)
    line: int = 1


@dataclass
class ScalarTypeDefinition:
    name: str
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class EnumTypeDefinition:
    name: str
    values: List[str] = field(default_factory=list)
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class UnionTypeDefinition:
    name: str
    members: List[str] = field(default_factory=list)
    directives: List[DirectiveNode] = field(default_factory=list)
    line: int = 1


@dataclass
class DocumentAST:
    operations: List[OperationDefinition] = field(default_factory=list)
    fragments: Dict[str, FragmentDefinition] = field(default_factory=dict)
    types: Dict[str, ObjectTypeDefinition] = field(default_factory=dict)
    scalars: Dict[str, ScalarTypeDefinition] = field(default_factory=dict)
    enums: Dict[str, EnumTypeDefinition] = field(default_factory=dict)
    unions: Dict[str, UnionTypeDefinition] = field(default_factory=dict)
    directive_defs: List[str] = field(default_factory=list)


# ======================================================================
# 3. Recursive-Descent GraphQL Parser (SDL + Executable Documents)
# ======================================================================
class GraphQLParser:
    """Zero-dependency recursive-descent parser for GraphQL SDL and Queries."""

    def __init__(self, tokens: List[Token], max_parse_depth: int = 128) -> None:
        self.tokens = tokens
        self.pos = 0
        self.max_parse_depth = max_parse_depth
        self._depth = 0

    def _cur(self) -> Token:
        return self.tokens[self.pos]

    def _peek(self, offset: int = 1) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def _advance(self) -> Token:
        tok = self.tokens[self.pos]
        if tok.kind != "EOF":
            self.pos += 1
        return tok

    def _expect(self, kind: str, value: Optional[str] = None) -> Token:
        tok = self._cur()
        if tok.kind != kind or (value is not None and tok.value != value):
            exp = f"{kind}({value})" if value else kind
            raise GraphQLSyntaxError(f"Expected {exp}, got {tok.kind}({tok.value!r})", tok.line, tok.col)
        return self._advance()

    def _match(self, kind: str, value: Optional[str] = None) -> bool:
        tok = self._cur()
        if tok.kind == kind and (value is None or tok.value == value):
            self._advance()
            return True
        return False

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > self.max_parse_depth:
            tok = self._cur()
            raise GraphQLSyntaxError(f"Parser recursion limit ({self.max_parse_depth}) exceeded", tok.line, tok.col)

    def _leave(self) -> None:
        self._depth -= 1

    def parse_document(self) -> DocumentAST:
        doc = DocumentAST()
        while self._cur().kind != "EOF":
            # Optional description string before SDL definitions
            if self._cur().kind == "STRING":
                self._advance()
            tok = self._cur()

            # Shorthand query { ... }
            if tok.kind == "PUNCT" and tok.value == "{":
                sels = self._parse_selection_set()
                doc.operations.append(OperationDefinition("query", None, [], [], sels, tok.line))
                continue

            if tok.kind == "NAME":
                kw = tok.value
                if kw in ("query", "mutation", "subscription"):
                    doc.operations.append(self._parse_operation())
                    continue
                if kw == "fragment":
                    frag = self._parse_fragment_def()
                    doc.fragments[frag.name] = frag
                    continue
                if kw == "extend":
                    self._advance()
                    self._parse_sdl_def(doc, is_extend=True)
                    continue
                if kw in ("type", "interface", "input", "scalar", "enum", "union", "schema", "directive"):
                    self._parse_sdl_def(doc, is_extend=False)
                    continue

            raise GraphQLSyntaxError(f"Unexpected token {tok.kind}({tok.value!r}) at top level", tok.line, tok.col)
        return doc

    def _parse_operation(self) -> OperationDefinition:
        op_tok = self._expect("NAME")
        name = None
        if self._cur().kind == "NAME":
            name = self._advance().value
        variables: List[Tuple[str, TypeRef]] = []
        if self._match("PUNCT", "("):
            while not self._match("PUNCT", ")"):
                self._expect("PUNCT", "$")
                vname = self._expect("NAME").value
                self._expect("PUNCT", ":")
                tref = self._parse_type_ref()
                if self._match("PUNCT", "="):
                    self._parse_value()
                self._parse_directives()
                variables.append((vname, tref))
        dirs = self._parse_directives()
        sels = self._parse_selection_set()
        return OperationDefinition(op_tok.value, name, variables, dirs, sels, op_tok.line)

    def _parse_fragment_def(self) -> FragmentDefinition:
        f_tok = self._expect("NAME", "fragment")
        name = self._expect("NAME").value
        self._expect("NAME", "on")
        tcond = self._expect("NAME").value
        dirs = self._parse_directives()
        sels = self._parse_selection_set()
        return FragmentDefinition(name, tcond, dirs, sels, f_tok.line)

    def _parse_selection_set(self) -> List[Any]:
        self._enter()
        try:
            self._expect("PUNCT", "{")
            selections: List[Any] = []
            while not self._match("PUNCT", "}"):
                if self._cur().kind == "EOF":
                    raise GraphQLSyntaxError("Unterminated selection set", self._cur().line, self._cur().col)
                if self._cur().kind == "SPREAD":
                    sp = self._advance()
                    if self._cur().kind == "NAME" and self._cur().value != "on":
                        fname = self._advance().value
                        dirs = self._parse_directives()
                        selections.append(FragmentSpread(fname, dirs, sp.line))
                    else:
                        tcond = None
                        if self._match("NAME", "on"):
                            tcond = self._expect("NAME").value
                        dirs = self._parse_directives()
                        nested = self._parse_selection_set()
                        selections.append(InlineFragment(tcond, dirs, nested, sp.line))
                else:
                    selections.append(self._parse_field_selection())
            return selections
        finally:
            self._leave()

    def _parse_field_selection(self) -> FieldSelection:
        first = self._expect("NAME")
        alias: Optional[str] = None
        name = first.value
        if self._match("PUNCT", ":"):
            alias = first.value
            name = self._expect("NAME").value
        args = self._parse_arguments()
        dirs = self._parse_directives()
        sels: List[Any] = []
        if self._cur().kind == "PUNCT" and self._cur().value == "{":
            sels = self._parse_selection_set()
        return FieldSelection(name, alias, args, dirs, sels, first.line)

    def _parse_arguments(self) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        if not self._match("PUNCT", "("):
            return args
        while not self._match("PUNCT", ")"):
            aname = self._expect("NAME").value
            self._expect("PUNCT", ":")
            args[aname] = self._parse_value()
        return args

    def _parse_directives(self) -> List[DirectiveNode]:
        dirs: List[DirectiveNode] = []
        while self._cur().kind == "PUNCT" and self._cur().value == "@":
            at = self._advance()
            dname = self._expect("NAME").value
            dargs = self._parse_arguments()
            dirs.append(DirectiveNode(dname, dargs, at.line))
        return dirs

    def _parse_value(self) -> Any:
        self._enter()
        try:
            tok = self._cur()
            if tok.kind == "PUNCT" and tok.value == "$":
                self._advance()
                vname = self._expect("NAME").value
                return {"$var": vname}
            if tok.kind == "INT":
                self._advance()
                return int(tok.value)
            if tok.kind == "FLOAT":
                self._advance()
                return float(tok.value)
            if tok.kind == "STRING":
                self._advance()
                return tok.value
            if tok.kind == "NAME":
                self._advance()
                if tok.value == "true":
                    return True
                if tok.value == "false":
                    return False
                if tok.value == "null":
                    return None
                return tok.value  # Enum value
            if tok.kind == "PUNCT" and tok.value == "[":
                self._advance()
                items: List[Any] = []
                while not self._match("PUNCT", "]"):
                    items.append(self._parse_value())
                return items
            if tok.kind == "PUNCT" and tok.value == "{":
                self._advance()
                obj: Dict[str, Any] = {}
                while not self._match("PUNCT", "}"):
                    k = self._expect("NAME").value
                    self._expect("PUNCT", ":")
                    obj[k] = self._parse_value()
                return obj
            raise GraphQLSyntaxError(f"Unexpected value token {tok.kind}({tok.value!r})", tok.line, tok.col)
        finally:
            self._leave()

    def _parse_type_ref(self) -> TypeRef:
        if self._match("PUNCT", "["):
            inner = self._parse_type_ref()
            self._expect("PUNCT", "]")
            non_null = self._match("PUNCT", "!")
            raw = f"[{inner.raw}]{'!' if non_null else ''}"
            return TypeRef(
                base_name=inner.base_name,
                is_list=True,
                is_non_null=non_null,
                inner_non_null=inner.is_non_null,
                nested_list_depth=inner.nested_list_depth + 1,
                raw=raw,
            )
        name = self._expect("NAME").value
        non_null = self._match("PUNCT", "!")
        return TypeRef(base_name=name, is_list=False, is_non_null=non_null, nested_list_depth=0, raw=name + ("!" if non_null else ""))

    def _parse_sdl_def(self, doc: DocumentAST, is_extend: bool = False) -> None:
        kw_tok = self._expect("NAME")
        kw = kw_tok.value
        if kw == "schema":
            self._parse_directives()
            if self._match("PUNCT", "{"):
                while not self._match("PUNCT", "}"):
                    self._expect("NAME")
                    self._expect("PUNCT", ":")
                    self._expect("NAME")
            return
        if kw == "directive":
            self._expect("PUNCT", "@")
            dname = self._expect("NAME").value
            self._parse_input_value_defs()
            self._match("NAME", "repeatable")
            self._expect("NAME", "on")
            self._match("PUNCT", "|")
            self._expect("NAME")
            while self._match("PUNCT", "|"):
                self._expect("NAME")
            doc.directive_defs.append(dname)
            return
        if kw == "scalar":
            sname = self._expect("NAME").value
            dirs = self._parse_directives()
            doc.scalars[sname] = ScalarTypeDefinition(sname, dirs, kw_tok.line)
            return
        if kw == "enum":
            ename = self._expect("NAME").value
            dirs = self._parse_directives()
            vals: List[str] = []
            if self._match("PUNCT", "{"):
                while not self._match("PUNCT", "}"):
                    if self._cur().kind == "STRING":
                        self._advance()
                    vals.append(self._expect("NAME").value)
                    self._parse_directives()
            doc.enums[ename] = EnumTypeDefinition(ename, vals, dirs, kw_tok.line)
            return
        if kw == "union":
            uname = self._expect("NAME").value
            dirs = self._parse_directives()
            members: List[str] = []
            if self._match("PUNCT", "="):
                self._match("PUNCT", "|")
                members.append(self._expect("NAME").value)
                while self._match("PUNCT", "|"):
                    members.append(self._expect("NAME").value)
            doc.unions[uname] = UnionTypeDefinition(uname, members, dirs, kw_tok.line)
            return
        if kw in ("type", "interface", "input"):
            tname = self._expect("NAME").value
            ifaces: List[str] = []
            if self._match("NAME", "implements"):
                self._match("PUNCT", "&")
                ifaces.append(self._expect("NAME").value)
                while self._match("PUNCT", "&"):
                    ifaces.append(self._expect("NAME").value)
            dirs = self._parse_directives()
            fields: List[FieldDefinition] = []
            if self._match("PUNCT", "{"):
                while not self._match("PUNCT", "}"):
                    if self._cur().kind == "STRING":
                        self._advance()
                    ftok = self._expect("NAME")
                    fargs = self._parse_input_value_defs() if kw != "input" else []
                    self._expect("PUNCT", ":")
                    tref = self._parse_type_ref()
                    if kw == "input" and self._match("PUNCT", "="):
                        self._parse_value()
                    fdirs = self._parse_directives()
                    fields.append(FieldDefinition(ftok.value, fargs, tref, fdirs, ftok.line))
            if is_extend and tname in doc.types:
                doc.types[tname].fields.extend(fields)
                doc.types[tname].directives.extend(dirs)
            else:
                doc.types[tname] = ObjectTypeDefinition(kw, tname, ifaces, dirs, fields, kw_tok.line)
            return
        raise GraphQLSyntaxError(f"Unsupported SDL keyword '{kw}'", kw_tok.line, kw_tok.col)

    def _parse_input_value_defs(self) -> List[InputValueDef]:
        defs: List[InputValueDef] = []
        if not self._match("PUNCT", "("):
            return defs
        while not self._match("PUNCT", ")"):
            if self._cur().kind == "STRING":
                self._advance()
            ntok = self._expect("NAME")
            self._expect("PUNCT", ":")
            tref = self._parse_type_ref()
            default_val = None
            if self._match("PUNCT", "="):
                default_val = self._parse_value()
            dirs = self._parse_directives()
            defs.append(InputValueDef(ntok.value, tref, default_val, dirs, ntok.line))
        return defs


def parse_graphql(source: str) -> DocumentAST:
    """Convenience helper to lex and parse any GraphQL SDL or Query document."""
    return GraphQLParser(lex_graphql(source)).parse_document()


# ======================================================================
# 4. Zero-Trust GraphQL SDL + Query AST Auditor (GQL-001 .. GQL-027)
# ======================================================================
AUTH_DIRECTIVES = {"auth", "requireauth", "requirescope", "hasrole", "authorized", "authenticated", "policy"}
OWNERSHIP_DIRECTIVES = {"owner", "tenantscope", "policy", "requireowner", "checkownership"}
RATELIMIT_DIRECTIVES = {"ratelimit", "cost", "complexity", "throttle"}
SENSITIVE_GUARD_DIRECTIVES = {"sensitive", "redact", "mask", "pii", "auth", "requireauth", "requirescope"}
PAGINATION_ARGS = {"first", "last", "limit", "take", "pagesize", "maxresults", "perpage"}

SENSITIVE_FIELD_PATTERNS = (
    "password",
    "passwd",
    "secret",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "ssn",
    "socialsecurity",
    "creditcard",
    "cardnumber",
    "cvv",
    "accesstoken",
    "refreshtoken",
    "sessiontoken",
    "bankaccount",
    "taxid",
)

SENSITIVE_QUERY_HINTS = (
    "user",
    "users",
    "account",
    "accounts",
    "invoice",
    "invoices",
    "payment",
    "payments",
    "order",
    "orders",
    "admin",
    "audit",
    "secret",
    "billing",
    "customer",
    "customers",
    "employee",
    "token",
    "key",
)

DEBUG_FIELD_HINTS = ("debug", "internal", "rawsql", "stacktrace", "dump", "eval", "shell")
ARBITRARY_SCALARS = {"JSON", "JSONObject", "Any", "Object", "Map", "Dynamic"}


def _value_nesting_depth(val: Any) -> int:
    if isinstance(val, dict):
        if "$var" in val and len(val) == 1:
            return 0
        if not val:
            return 1
        return 1 + max(_value_nesting_depth(v) for v in val.values())
    if isinstance(val, list):
        if not val:
            return 1
        return 1 + max(_value_nesting_depth(v) for v in val)
    return 0


def _dir_names(dirs: List[DirectiveNode]) -> Set[str]:
    return {d.name.lower() for d in dirs}


def _is_sensitive_field_name(name: str) -> bool:
    low = name.lower()
    return any(p in low for p in SENSITIVE_FIELD_PATTERNS)


class GraphQLZeroTrustAuditor:
    """Audits GraphQL SDL Schemas, Executable Queries, and Cross-Document Pairs."""

    def __init__(
        self,
        max_depth: int = 6,
        max_aliases: int = 10,
        max_complexity: int = 250,
        max_duplicates: int = 6,
        max_directives: int = 12,
        max_page_size: int = 100,
    ) -> None:
        self.max_depth = max_depth
        self.max_aliases = max_aliases
        self.max_complexity = max_complexity
        self.max_duplicates = max_duplicates
        self.max_directives = max_directives
        self.max_page_size = max_page_size

    def audit(
        self,
        sdl_source: Optional[str] = None,
        query_source: Optional[str] = None,
        source_name: str = "graphql-input",
        suppressed_fingerprints: Optional[Set[str]] = None,
    ) -> AuditReport:
        findings: List[Finding] = []
        sdl_ast: Optional[DocumentAST] = None
        query_ast: Optional[DocumentAST] = None

        if sdl_source:
            sdl_ast = parse_graphql(sdl_source)
            findings.extend(self._audit_sdl(sdl_ast, source_name))
        if query_source:
            query_ast = parse_graphql(query_source)
            findings.extend(self._audit_query_doc(query_ast, sdl_ast, source_name))
        if sdl_ast and query_ast:
            findings.extend(self._audit_cross_doc(sdl_ast, query_ast, source_name))

        dedup: Dict[str, Finding] = {}
        for f in findings:
            dedup[f.fingerprint] = f
        ordered = sorted(
            dedup.values(),
            key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.rule_id, x.resource, x.fingerprint),
        )

        suppressed_count = 0
        if suppressed_fingerprints:
            kept: List[Finding] = []
            for f in ordered:
                if f.fingerprint in suppressed_fingerprints:
                    suppressed_count += 1
                else:
                    kept.append(f)
            ordered = kept

        return AuditReport(
            tool=GQL_TOOL_NAME,
            version=GQL_TOOL_VERSION,
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            findings=ordered,
            suppressed_count=suppressed_count,
        )

    # ------------------------------------------------------------------
    # Query AST & DoS Auditing (GQL-001 .. GQL-012)
    # ------------------------------------------------------------------
    def _audit_query_doc(self, doc: DocumentAST, sdl: Optional[DocumentAST], src: str) -> List[Finding]:
        findings: List[Finding] = []

        # GQL-002: Fragment spread cycle detection via DFS 3-color graph traversal
        frag_edges: Dict[str, Set[str]] = {}
        for fname, fdef in doc.fragments.items():
            spreads: Set[str] = set()
            self._collect_spreads(fdef.selections, spreads)
            frag_edges[fname] = spreads

        cycle_nodes = self._find_fragment_cycles(frag_edges)
        if cycle_nodes:
            findings.append(
                Finding(
                    rule_id="GQL-002",
                    severity="CRITICAL",
                    cloud="graphql",
                    resource=f"{src}:fragments",
                    message=f"Cyclic fragment spread detected involving fragment(s): {', '.join(sorted(cycle_nodes))}.",
                    evidence={"cycle_fragments": sorted(cycle_nodes)},
                )
            )

        for idx, op in enumerate(doc.operations):
            op_label = op.name or f"{op.operation}#{idx}"
            stats = {
                "max_depth": 0,
                "alias_count": 0,
                "field_counts": {},
                "total_directives": len(op.directives),
                "repeated_directive_node": False,
                "introspection": [],
                "bad_pagination": [],
                "max_inline_depth": 0,
                "inline_count": 0,
                "max_arg_nesting": 0,
            }
            self._check_node_directives(op.directives, stats)

            est_cost = self._walk_selections(
                op.selections,
                doc.fragments,
                depth=1,
                inline_depth=0,
                visited_frags=set(),
                stats=stats,
            )

            # GQL-001: Depth bomb
            if stats["max_depth"] > self.max_depth:
                findings.append(
                    Finding(
                        rule_id="GQL-001",
                        severity="CRITICAL",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' nesting depth {stats['max_depth']} exceeds maximum allowed {self.max_depth}.",
                        evidence={"depth": stats["max_depth"], "limit": self.max_depth},
                    )
                )

            # GQL-003: Alias amplification
            if stats["alias_count"] > self.max_aliases:
                findings.append(
                    Finding(
                        rule_id="GQL-003",
                        severity="HIGH",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' uses {stats['alias_count']} aliases (limit {self.max_aliases}), risking alias batching DoS.",
                        evidence={"alias_count": stats["alias_count"], "limit": self.max_aliases},
                    )
                )

            # GQL-004: Multiplicative complexity explosion
            if est_cost > self.max_complexity:
                findings.append(
                    Finding(
                        rule_id="GQL-004",
                        severity="CRITICAL",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' static complexity cost {est_cost} exceeds budget {self.max_complexity}.",
                        evidence={"complexity": est_cost, "budget": self.max_complexity},
                    )
                )

            # GQL-005: Duplicate field overload
            over_dups = {k: v for k, v in stats["field_counts"].items() if v > self.max_duplicates}
            if over_dups:
                findings.append(
                    Finding(
                        rule_id="GQL-005",
                        severity="HIGH",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' repeats field selection(s) beyond threshold ({self.max_duplicates}): {over_dups}.",
                        evidence={"duplicate_fields": over_dups, "limit": self.max_duplicates},
                    )
                )

            # GQL-006: Directive overload
            if stats["total_directives"] > self.max_directives or stats["repeated_directive_node"]:
                findings.append(
                    Finding(
                        rule_id="GQL-006",
                        severity="HIGH",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' exhibits directive overload (total={stats['total_directives']}, repeated={stats['repeated_directive_node']}).",
                        evidence={"total_directives": stats["total_directives"], "repeated": stats["repeated_directive_node"]},
                    )
                )

            # GQL-007: Introspection exposure
            if stats["introspection"]:
                findings.append(
                    Finding(
                        rule_id="GQL-007",
                        severity="HIGH",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' invokes GraphQL introspection field(s): {', '.join(sorted(set(stats['introspection'])))}.",
                        evidence={"fields": sorted(set(stats["introspection"]))},
                    )
                )

            # GQL-008: Excessive or invalid pagination argument
            if stats["bad_pagination"]:
                findings.append(
                    Finding(
                        rule_id="GQL-008",
                        severity="HIGH",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' specifies invalid/excessive pagination bound(s): {stats['bad_pagination']}.",
                        evidence={"bad_pagination": stats["bad_pagination"], "max_page_size": self.max_page_size},
                    )
                )

            # GQL-009: Inline fragment nesting abuse
            if stats["max_inline_depth"] > 3 or stats["inline_count"] > 8:
                findings.append(
                    Finding(
                        rule_id="GQL-009",
                        severity="MEDIUM",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' uses excessive inline fragments (max_depth={stats['max_inline_depth']}, count={stats['inline_count']}).",
                        evidence={"max_inline_depth": stats["max_inline_depth"], "inline_count": stats["inline_count"]},
                    )
                )

            # GQL-010: Deep input argument nesting
            if stats["max_arg_nesting"] > 4:
                findings.append(
                    Finding(
                        rule_id="GQL-010",
                        severity="MEDIUM",
                        cloud="graphql",
                        resource=f"{src}:{op_label}",
                        message=f"Operation '{op_label}' contains deeply nested argument value (depth={stats['max_arg_nesting']} > 4).",
                        evidence={"max_arg_nesting": stats["max_arg_nesting"]},
                    )
                )

            # GQL-011: Batched multi-mutation operation
            if op.operation == "mutation":
                root_fields = [s for s in op.selections if isinstance(s, FieldSelection)]
                if len(root_fields) > 1:
                    findings.append(
                        Finding(
                            rule_id="GQL-011",
                            severity="HIGH",
                            cloud="graphql",
                            resource=f"{src}:{op_label}",
                            message=f"Mutation '{op_label}' batches {len(root_fields)} root mutation selections in a single request.",
                            evidence={"root_mutation_count": len(root_fields), "fields": [f.name for f in root_fields]},
                        )
                    )

            # GQL-012: Unconstrained subscription
            if op.operation == "subscription":
                root_fields = [s for s in op.selections if isinstance(s, FieldSelection)]
                unfiltered = [f.name for f in root_fields if not f.arguments]
                if unfiltered or stats["max_depth"] > 3:
                    findings.append(
                        Finding(
                            rule_id="GQL-012",
                            severity="MEDIUM",
                            cloud="graphql",
                            resource=f"{src}:{op_label}",
                            message=f"Subscription '{op_label}' lacks scoping filter arguments ({unfiltered}) or exceeds safe subscription depth ({stats['max_depth']}).",
                            evidence={"unfiltered_fields": unfiltered, "depth": stats["max_depth"]},
                        )
                    )

        return findings

    def _collect_spreads(self, selections: List[Any], out: Set[str]) -> None:
        for sel in selections:
            if isinstance(sel, FragmentSpread):
                out.add(sel.name)
            elif isinstance(sel, (FieldSelection, InlineFragment)):
                self._collect_spreads(sel.selections, out)

    def _find_fragment_cycles(self, edges: Dict[str, Set[str]]) -> Set[str]:
        color: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
        in_cycle: Set[str] = set()

        def dfs(node: str, stack: List[str]) -> None:
            color[node] = 1
            stack.append(node)
            for nxt in edges.get(node, set()):
                if nxt not in edges:
                    continue
                st = color.get(nxt, 0)
                if st == 1:
                    idx = stack.index(nxt)
                    in_cycle.update(stack[idx:])
                elif st == 0:
                    dfs(nxt, stack)
            stack.pop()
            color[node] = 2

        for node in sorted(edges):
            if color.get(node, 0) == 0:
                dfs(node, [])
        return in_cycle

    def _check_node_directives(self, dirs: List[DirectiveNode], stats: Dict[str, Any]) -> None:
        seen: Set[str] = set()
        for d in dirs:
            dn = d.name.lower()
            if dn in seen:
                stats["repeated_directive_node"] = True
            seen.add(dn)

    def _walk_selections(
        self,
        selections: List[Any],
        fragments: Dict[str, FragmentDefinition],
        depth: int,
        inline_depth: int,
        visited_frags: Set[str],
        stats: Dict[str, Any],
    ) -> int:
        total_cost = 0
        for sel in selections:
            if isinstance(sel, FieldSelection):
                if depth > stats["max_depth"]:
                    stats["max_depth"] = depth
                if sel.alias is not None:
                    stats["alias_count"] += 1
                stats["field_counts"][sel.name] = stats["field_counts"].get(sel.name, 0) + 1
                stats["total_directives"] += len(sel.directives)
                self._check_node_directives(sel.directives, stats)
                if sel.name in ("__schema", "__type"):
                    stats["introspection"].append(sel.name)

                multiplier = 1
                for ak, av in sel.arguments.items():
                    nest = _value_nesting_depth(av)
                    if nest > stats["max_arg_nesting"]:
                        stats["max_arg_nesting"] = nest
                    if ak.lower() in PAGINATION_ARGS:
                        if isinstance(av, int):
                            if av <= 0 or av > self.max_page_size:
                                stats["bad_pagination"].append({ak: av})
                            multiplier = max(multiplier, min(max(av, 1), 1000))
                        else:
                            multiplier = max(multiplier, 20)

                child_cost = 0
                if sel.selections:
                    child_cost = self._walk_selections(
                        sel.selections,
                        fragments,
                        depth + 1,
                        inline_depth,
                        visited_frags,
                        stats,
                    )
                field_cost = 1 + (multiplier * child_cost if child_cost else 0)
                total_cost += field_cost

            elif isinstance(sel, InlineFragment):
                stats["inline_count"] += 1
                new_id = inline_depth + 1
                if new_id > stats["max_inline_depth"]:
                    stats["max_inline_depth"] = new_id
                stats["total_directives"] += len(sel.directives)
                self._check_node_directives(sel.directives, stats)
                total_cost += self._walk_selections(
                    sel.selections,
                    fragments,
                    depth,
                    new_id,
                    visited_frags,
                    stats,
                )

            elif isinstance(sel, FragmentSpread):
                stats["total_directives"] += len(sel.directives)
                self._check_node_directives(sel.directives, stats)
                if sel.name in fragments and sel.name not in visited_frags:
                    fdef = fragments[sel.name]
                    total_cost += self._walk_selections(
                        fdef.selections,
                        fragments,
                        depth,
                        inline_depth,
                        visited_frags | {sel.name},
                        stats,
                    )
        return total_cost

    # ------------------------------------------------------------------
    # GraphQL SDL Schema AuthZ & Governance Auditing (GQL-013 .. GQL-024)
    # ------------------------------------------------------------------
    def _audit_sdl(self, doc: DocumentAST, src: str) -> List[Finding]:
        findings: List[Finding] = []

        for tname, tdef in doc.types.items():
            t_dirs = _dir_names(tdef.directives)
            is_federated_entity = "key" in t_dirs

            for f in tdef.fields:
                f_dirs = _dir_names(f.directives)
                all_dirs = t_dirs | f_dirs
                has_auth = bool(all_dirs & AUTH_DIRECTIVES)
                has_owner = bool(all_dirs & OWNERSHIP_DIRECTIVES)
                has_ratelimit = bool(all_dirs & RATELIMIT_DIRECTIVES)
                arg_names_low = {a.name.lower() for a in f.arguments}
                fname_low = f.name.lower()

                # GQL-013: Sensitive Query field missing @auth
                if tname == "Query":
                    is_sens_query = any(h in fname_low for h in SENSITIVE_QUERY_HINTS)
                    if is_sens_query and not has_auth:
                        findings.append(
                            Finding(
                                rule_id="GQL-013",
                                severity="HIGH",
                                cloud="graphql-sdl",
                                resource=f"{src}:Query.{f.name}",
                                message=f"Sensitive SDL Query field 'Query.{f.name}' lacks @auth/@requireAuth/@requireScope directive.",
                                evidence={"field": f.name, "type": f.type_ref.raw},
                            )
                        )
                    # GQL-017: Unbounded list query without pagination argument
                    if f.type_ref.is_list and not (arg_names_low & PAGINATION_ARGS):
                        findings.append(
                            Finding(
                                rule_id="GQL-017",
                                severity="HIGH",
                                cloud="graphql-sdl",
                                resource=f"{src}:Query.{f.name}",
                                message=f"List-returning Query field 'Query.{f.name}: {f.type_ref.raw}' lacks pagination bound argument (first/limit/pageSize).",
                                evidence={"field": f.name, "return_type": f.type_ref.raw},
                            )
                        )

                # GQL-014 & GQL-024: Mutation auth enforcement
                if tname == "Mutation":
                    is_public_marked = "public" in f_dirs or any(
                        d.name.lower() in AUTH_DIRECTIVES and str(d.arguments.get("role", "")).upper() in ("PUBLIC", "ANONYMOUS", "NONE")
                        for d in f.directives
                    )
                    if is_public_marked:
                        findings.append(
                            Finding(
                                rule_id="GQL-024",
                                severity="CRITICAL",
                                cloud="graphql-sdl",
                                resource=f"{src}:Mutation.{f.name}",
                                message=f"Mutation 'Mutation.{f.name}' is annotated with overly permissive public role.",
                                evidence={"field": f.name, "directives": [d.name for d in f.directives]},
                            )
                        )
                    elif not has_auth:
                        findings.append(
                            Finding(
                                rule_id="GQL-014",
                                severity="CRITICAL",
                                cloud="graphql-sdl",
                                resource=f"{src}:Mutation.{f.name}",
                                message=f"SDL Mutation 'Mutation.{f.name}' lacks mandatory @auth/@requireAuth/@requireScope directive.",
                                evidence={"field": f.name},
                            )
                        )

                # GQL-015: Subscription auth enforcement
                if tname == "Subscription" and not has_auth:
                    findings.append(
                        Finding(
                            rule_id="GQL-015",
                            severity="HIGH",
                            cloud="graphql-sdl",
                            resource=f"{src}:Subscription.{f.name}",
                            message=f"SDL Subscription 'Subscription.{f.name}' lacks @auth/@requireAuth directive.",
                            evidence={"field": f.name},
                        )
                    )

                # GQL-016: List-returning root field missing @rateLimit/@cost
                if tname in ("Query", "Mutation") and f.type_ref.is_list and not has_ratelimit:
                    findings.append(
                        Finding(
                            rule_id="GQL-016",
                            severity="MEDIUM",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"List-returning field '{tname}.{f.name}' lacks @rateLimit or @cost governance directive.",
                            evidence={"field": f"{tname}.{f.name}", "return_type": f.type_ref.raw},
                        )
                    )

                # GQL-018: Sensitive PII/Credential field exposed without guard
                if tdef.kind != "input" and _is_sensitive_field_name(f.name) and not (all_dirs & SENSITIVE_GUARD_DIRECTIVES):
                    findings.append(
                        Finding(
                            rule_id="GQL-018",
                            severity="CRITICAL",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"Sensitive PII/credential field '{tname}.{f.name}' exposed without @sensitive, @redact, or @auth guard.",
                            evidence={"type": tname, "field": f.name},
                        )
                    )

                # GQL-019: IDOR-prone ID lookup/mutation missing ownership/tenant directive
                has_id_arg = any(a.type_ref.base_name == "ID" or a.name.lower() in ("id", "userid", "accountid", "orderid") for a in f.arguments)
                idor_name = (
                    tname == "Mutation" and (fname_low.startswith(("update", "delete", "remove", "cancel", "transfer", "set")))
                ) or (
                    tname == "Query" and (fname_low in ("node", "user", "account", "order", "invoice") or fname_low.endswith("byid"))
                )
                if has_id_arg and idor_name and not has_owner:
                    findings.append(
                        Finding(
                            rule_id="GQL-019",
                            severity="HIGH",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"IDOR-prone field '{tname}.{f.name}' accepts an ID argument without @owner/@tenantScope/@policy check.",
                            evidence={"field": f"{tname}.{f.name}", "args": [a.name for a in f.arguments]},
                        )
                    )

                # GQL-020: Arbitrary JSON/Any scalar usage
                uses_arb = f.type_ref.base_name in ARBITRARY_SCALARS or any(
                    a.type_ref.base_name in ARBITRARY_SCALARS for a in f.arguments
                )
                if uses_arb:
                    findings.append(
                        Finding(
                            rule_id="GQL-020",
                            severity="MEDIUM",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"Field '{tname}.{f.name}' uses unstructured arbitrary scalar ({f.type_ref.base_name}) bypassing schema typing.",
                            evidence={"field": f"{tname}.{f.name}", "return_type": f.type_ref.raw},
                        )
                    )

                # GQL-021: Deprecated legacy auth/admin field still exposed
                if "deprecated" in f_dirs and any(h in fname_low for h in ("admin", "legacy", "auth", "token", "login", "bypass")):
                    findings.append(
                        Finding(
                            rule_id="GQL-021",
                            severity="LOW",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"Deprecated security-sensitive field '{tname}.{f.name}' remains exposed in production SDL.",
                            evidence={"field": f"{tname}.{f.name}"},
                        )
                    )

                # GQL-022: Federated @key entity missing @auth guard on sensitive/internal fields
                if is_federated_entity and not has_auth and (
                    _is_sensitive_field_name(f.name) or any(h in fname_low for h in ("email", "billing", "role", "permissions", "internal"))
                ):
                    findings.append(
                        Finding(
                            rule_id="GQL-022",
                            severity="HIGH",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"Federated @key entity '{tname}' exposes sensitive field '{f.name}' without subgraph @auth guard.",
                            evidence={"entity": tname, "field": f.name},
                        )
                    )

                # GQL-023: Debug/diagnostic field exposed in schema
                if any(fname_low.startswith(h) or h in fname_low for h in DEBUG_FIELD_HINTS):
                    findings.append(
                        Finding(
                            rule_id="GQL-023",
                            severity="HIGH",
                            cloud="graphql-sdl",
                            resource=f"{src}:{tname}.{f.name}",
                            message=f"Internal debug/diagnostic field '{tname}.{f.name}' is exposed in GraphQL SDL.",
                            evidence={"field": f"{tname}.{f.name}"},
                        )
                    )

        return findings

    # ------------------------------------------------------------------
    # Cross-Document SDL + Query Correlation (GQL-025 .. GQL-027)
    # ------------------------------------------------------------------
    def _audit_cross_doc(self, sdl: DocumentAST, query_doc: DocumentAST, src: str) -> List[Finding]:
        findings: List[Finding] = []
        mut_type = sdl.types.get("Mutation")
        mut_fields = {f.name: f for f in mut_type.fields} if mut_type else {}

        for idx, op in enumerate(query_doc.operations):
            op_label = op.name or f"{op.operation}#{idx}"
            root_type_name = {"query": "Query", "mutation": "Mutation", "subscription": "Subscription"}[op.operation]

            # GQL-025: Query doc invokes unauthenticated SDL mutation
            if op.operation == "mutation":
                for sel in op.selections:
                    if isinstance(sel, FieldSelection) and sel.name in mut_fields:
                        fdef = mut_fields[sel.name]
                        if not (_dir_names(fdef.directives) & AUTH_DIRECTIVES):
                            findings.append(
                                Finding(
                                    rule_id="GQL-025",
                                    severity="CRITICAL",
                                    cloud="graphql-cross",
                                    resource=f"{src}:{op_label}->Mutation.{sel.name}",
                                    message=f"Executable mutation '{op_label}' invokes unauthenticated SDL mutation 'Mutation.{sel.name}'.",
                                    evidence={"operation": op_label, "mutation": sel.name},
                                )
                            )

            # GQL-026 & GQL-027: Traverse Query AST against SDL types
            self._correlate_selections(
                sdl,
                query_doc.fragments,
                root_type_name,
                op.selections,
                list_edges_crossed=0,
                op_label=op_label,
                src=src,
                visited_frags=set(),
                findings=findings,
            )

        return findings

    def _correlate_selections(
        self,
        sdl: DocumentAST,
        fragments: Dict[str, FragmentDefinition],
        current_type_name: str,
        selections: List[Any],
        list_edges_crossed: int,
        op_label: str,
        src: str,
        visited_frags: Set[str],
        findings: List[Finding],
    ) -> None:
        tdef = sdl.types.get(current_type_name)
        field_map = {f.name: f for f in tdef.fields} if tdef else {}
        t_dirs = _dir_names(tdef.directives) if tdef else set()

        for sel in selections:
            if isinstance(sel, FieldSelection):
                fdef = field_map.get(sel.name)
                if not fdef:
                    continue
                new_lists = list_edges_crossed + (1 if fdef.type_ref.is_list else 0)
                if new_lists >= 2:
                    findings.append(
                        Finding(
                            rule_id="GQL-026",
                            severity="CRITICAL",
                            cloud="graphql-cross",
                            resource=f"{src}:{op_label}->{current_type_name}.{sel.name}",
                            message=f"Query '{op_label}' traverses {new_lists} nested list edges via '{current_type_name}.{sel.name}' causing multiplicative resolver fanout.",
                            evidence={"operation": op_label, "edge": f"{current_type_name}.{sel.name}", "list_depth": new_lists},
                        )
                    )
                f_dirs = t_dirs | _dir_names(fdef.directives)
                if _is_sensitive_field_name(fdef.name) and not (f_dirs & SENSITIVE_GUARD_DIRECTIVES):
                    findings.append(
                        Finding(
                            rule_id="GQL-027",
                            severity="HIGH",
                            cloud="graphql-cross",
                            resource=f"{src}:{op_label}->{current_type_name}.{sel.name}",
                            message=f"Query '{op_label}' selects unguarded sensitive SDL field '{current_type_name}.{sel.name}'.",
                            evidence={"operation": op_label, "field": f"{current_type_name}.{sel.name}"},
                        )
                    )
                if sel.selections:
                    self._correlate_selections(
                        sdl,
                        fragments,
                        fdef.type_ref.base_name,
                        sel.selections,
                        new_lists,
                        op_label,
                        src,
                        visited_frags,
                        findings,
                    )
            elif isinstance(sel, InlineFragment):
                nxt_type = sel.type_condition or current_type_name
                self._correlate_selections(
                    sdl, fragments, nxt_type, sel.selections, list_edges_crossed, op_label, src, visited_frags, findings
                )
            elif isinstance(sel, FragmentSpread) and sel.name in fragments and sel.name not in visited_frags:
                fdef_frag = fragments[sel.name]
                self._correlate_selections(
                    sdl,
                    fragments,
                    fdef_frag.type_condition,
                    fdef_frag.selections,
                    list_edges_crossed,
                    op_label,
                    src,
                    visited_frags | {sel.name},
                    findings,
                )


def graphql_report_to_sarif(report: AuditReport) -> Dict[str, Any]:
    return report_to_sarif(report, rules_catalog=GQL_RULE_CATALOG)


def graphql_report_to_markdown(report: AuditReport) -> str:
    return report_to_markdown(report)
