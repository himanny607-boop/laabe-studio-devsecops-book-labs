#!/usr/bin/env python3
"""Zero-Dependency GraphQL Lexer, Recursive-Descent AST Parser & Complexity Auditor.

Pure Python 3.11+ standard-library implementation featuring:
  1. Spec-aligned GraphQL Lexer (comments, commas, block strings, escaped strings,
     numbers, names, punctuators, line/column tracking, and token/byte DoS guards).
  2. Recursive-Descent AST Parser (query/mutation/subscription, shorthand queries,
     variables, aliases, arguments, directives, inline fragments, fragment spreads,
     and fragment definitions) with bounded recursion depth.
  3. Three-Color DFS circular fragment detector (WHITE/GRAY/BLACK cycle discovery).
  4. Weighted Complexity & Exponential List Multiplier Budgeting Engine.
  5. 20 deterministic GraphQL security & DoS rules (GQL-001 through GQL-020).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from k8s_netpol_auditor import AuditFinding

# ---------------------------------------------------------------------------
# Rule Catalog (GQL-001 through GQL-020)
# ---------------------------------------------------------------------------

GQL_RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "GQL-001": {
        "severity": "CRITICAL",
        "category": "Depth Protection",
        "title": "Query AST nesting depth exceeds configured maximum",
        "remediation": (
            "Flatten nested selections or enforce persisted queries so effective "
            "post-fragment nesting depth stays within max_depth."
        ),
    },
    "GQL-002": {
        "severity": "CRITICAL",
        "category": "Complexity Budgeting",
        "title": "Weighted query complexity with list multipliers exceeds budget",
        "remediation": (
            "Reduce nested list pagination multipliers, split expensive views into "
            "paginated requests, or lower field cost below max_complexity."
        ),
    },
    "GQL-003": {
        "severity": "CRITICAL",
        "category": "Graph Safety",
        "title": "Circular fragment spread cycle detected (infinite expansion DoS)",
        "remediation": (
            "Break cyclic fragment dependencies so the fragment reference graph forms a strict DAG."
        ),
    },
    "GQL-004": {
        "severity": "CRITICAL",
        "category": "Alias Amplification",
        "title": "Alias amplification or excessive repeated field aliasing detected",
        "remediation": (
            "Cap total aliases and repeated same-field aliases per operation to prevent "
            "rate-limit bypass and resolver CPU amplification."
        ),
    },
    "GQL-005": {
        "severity": "HIGH",
        "category": "Information Disclosure",
        "title": "GraphQL schema introspection field (__schema / __type) queried",
        "remediation": (
            "Disable introspection in production gateways and reject queries containing "
            "__schema or __type fields."
        ),
    },
    "GQL-006": {
        "severity": "MEDIUM",
        "category": "Information Disclosure",
        "title": "Excessive __typename probing detected in single operation",
        "remediation": (
            "Limit __typename selections to legitimate client cache normalization needs."
        ),
    },
    "GQL-007": {
        "severity": "HIGH",
        "category": "Batching Control",
        "title": "Multi-operation batching/stacking exceeds allowed operation count",
        "remediation": (
            "Restrict each GraphQL document to a single operation in strict production mode."
        ),
    },
    "GQL-008": {
        "severity": "MEDIUM",
        "category": "Observability & Allowlisting",
        "title": "Anonymous GraphQL operation lacks an explicit operation name",
        "remediation": (
            "Assign a descriptive operation name (e.g., query GetOrderSummary) to enable "
            "APM telemetry, rate limiting, and persisted-query allowlisting."
        ),
    },
    "GQL-009": {
        "severity": "CRITICAL",
        "category": "Directive Flooding",
        "title": "Directive overloading or duplicate non-repeatable directives detected",
        "remediation": (
            "Cap directives per AST node and per document, and reject duplicate @include/@skip stacks."
        ),
    },
    "GQL-010": {
        "severity": "HIGH",
        "category": "Pagination Governance",
        "title": "Collection/list field queried without explicit pagination bound",
        "remediation": (
            "Require an explicit pagination argument (first, last, limit, take, or pageSize) "
            "on every list-returning field."
        ),
    },
    "GQL-011": {
        "severity": "HIGH",
        "category": "Pagination Governance",
        "title": "Pagination argument exceeds safe page-size cap or is non-positive",
        "remediation": (
            "Keep pagination bounds within 1..max_page_size (default 100) to prevent memory exhaustion."
        ),
    },
    "GQL-012": {
        "severity": "HIGH",
        "category": "Breadth Control",
        "title": "Selection breadth or total expanded field count exceeds threshold",
        "remediation": (
            "Trim overly wide field selections and break mega-queries into cohesive domain queries."
        ),
    },
    "GQL-013": {
        "severity": "HIGH",
        "category": "Fragment Integrity",
        "title": "Fragment spread references an undefined fragment",
        "remediation": (
            "Define every referenced fragment inside the document or remove dangling spreads."
        ),
    },
    "GQL-014": {
        "severity": "LOW",
        "category": "Fragment Hygiene",
        "title": "Unused/orphaned fragment definition detected in document",
        "remediation": (
            "Remove dead fragment definitions to reduce payload bytes and static analysis noise."
        ),
    },
    "GQL-015": {
        "severity": "CRITICAL",
        "category": "Mutation Abuse",
        "title": "Mutation aliasing or multi-mutation batching in a single request",
        "remediation": (
            "Allow at most one unaliased root mutation field per request to block OTP, "
            "credential-stuffing, and payment-replay batching."
        ),
    },
    "GQL-016": {
        "severity": "HIGH",
        "category": "Subscription Hardening",
        "title": "Subscription lacks scoping filter argument or exceeds strict depth limit",
        "remediation": (
            "Require an explicit filter/channel argument on subscriptions and keep depth <= 4."
        ),
    },
    "GQL-017": {
        "severity": "HIGH",
        "category": "Parser DoS Protection",
        "title": "GraphQL query payload exceeds maximum byte length or token count",
        "remediation": (
            "Reject oversized queries at the ingress gateway before AST expansion."
        ),
    },
    "GQL-018": {
        "severity": "HIGH",
        "category": "Data Protection",
        "title": "Sensitive/privileged field requested or hardcoded secret in argument/default",
        "remediation": (
            "Remove sensitive internal fields from client queries and pass secrets via authenticated headers, never literals."
        ),
    },
    "GQL-019": {
        "severity": "MEDIUM",
        "category": "AST Obfuscation",
        "title": "Deeply nested inline fragment chain (>2 levels) obscures query structure",
        "remediation": (
            "Flatten nested inline fragments to at most two levels to prevent scanner evasion."
        ),
    },
    "GQL-020": {
        "severity": "MEDIUM",
        "category": "Streaming Governance",
        "title": "Incremental delivery directive (@defer / @stream) lacks explicit guard",
        "remediation": (
            "Restrict @defer/@stream in public gateways or require bounded initialCount/if controls."
        ),
    },
}

PAGINATION_ARG_NAMES: FrozenSet[str] = frozenset(
    {"first", "last", "limit", "take", "pageSize", "page_size", "count"}
)

DEFAULT_LIST_FIELDS: FrozenSet[str] = frozenset(
    {
        "users",
        "posts",
        "comments",
        "orders",
        "items",
        "products",
        "messages",
        "edges",
        "nodes",
        "transactions",
        "events",
        "logs",
        "auditLogs",
        "friends",
        "followers",
        "repositories",
        "issues",
        "invoices",
    }
)

DEFAULT_SENSITIVE_FIELDS: FrozenSet[str] = frozenset(
    {
        "passwordHash",
        "password_hash",
        "hashedPassword",
        "secretKey",
        "secret_key",
        "apiToken",
        "api_token",
        "privateKey",
        "private_key",
        "ssn",
        "creditCardNumber",
        "internalDebug",
        "rawEnv",
    }
)

DEFAULT_FIELD_WEIGHTS: Dict[str, int] = {
    "search": 10,
    "auditLogs": 8,
    "transactions": 6,
    "users": 4,
    "orders": 4,
    "posts": 3,
    "comments": 2,
    "login": 15,
    "resetPassword": 15,
    "transferFunds": 20,
}

NON_REPEATABLE_DIRECTIVES: FrozenSet[str] = frozenset({"include", "skip", "defer", "stream", "deprecated"})


class GraphQLSyntaxError(ValueError):
    """Raised when GraphQL source contains lexical or grammatical errors."""


# ---------------------------------------------------------------------------
# Lexer Tokens & AST Nodes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Token:
    kind: str  # NAME, INT, FLOAT, STRING, PUNCT, EOF
    value: str
    line: int
    col: int


@dataclass(frozen=True)
class ValueNode:
    kind: str  # INT, FLOAT, STRING, BOOL, NULL, ENUM, VARIABLE, LIST, OBJECT
    value: Any
    line: int


@dataclass(frozen=True)
class ArgumentNode:
    name: str
    value: ValueNode
    line: int


@dataclass(frozen=True)
class DirectiveNode:
    name: str
    arguments: Tuple[ArgumentNode, ...]
    line: int


@dataclass(frozen=True)
class VariableDefinition:
    name: str
    type_name: str
    default_value: Optional[ValueNode]
    directives: Tuple[DirectiveNode, ...]
    line: int


@dataclass(frozen=True)
class SelectionSet:
    selections: Tuple["SelectionNode", ...]
    line: int


@dataclass(frozen=True)
class FieldNode:
    name: str
    alias: Optional[str]
    arguments: Tuple[ArgumentNode, ...]
    directives: Tuple[DirectiveNode, ...]
    selection_set: Optional[SelectionSet]
    line: int


@dataclass(frozen=True)
class InlineFragmentNode:
    type_condition: Optional[str]
    directives: Tuple[DirectiveNode, ...]
    selection_set: SelectionSet
    line: int


@dataclass(frozen=True)
class FragmentSpreadNode:
    name: str
    directives: Tuple[DirectiveNode, ...]
    line: int


SelectionNode = FieldNode | InlineFragmentNode | FragmentSpreadNode


@dataclass(frozen=True)
class OperationDefinition:
    operation_type: str  # query, mutation, subscription
    name: Optional[str]
    variables: Tuple[VariableDefinition, ...]
    directives: Tuple[DirectiveNode, ...]
    selection_set: SelectionSet
    line: int


@dataclass(frozen=True)
class FragmentDefinition:
    name: str
    type_condition: str
    directives: Tuple[DirectiveNode, ...]
    selection_set: SelectionSet
    line: int


@dataclass(frozen=True)
class DocumentNode:
    operations: Tuple[OperationDefinition, ...]
    fragments: Dict[str, FragmentDefinition]
    token_count: int
    byte_length: int


@dataclass(frozen=True)
class ComplexityConfig:
    max_depth: int = 7
    max_complexity: int = 1000
    max_total_aliases: int = 15
    max_same_field_aliases: int = 5
    max_operations: int = 1
    max_directives_per_node: int = 3
    max_total_directives: int = 10
    max_page_size: int = 100
    default_unbounded_list_multiplier: int = 25
    max_breadth: int = 25
    max_total_fields: int = 100
    max_subscription_depth: int = 4
    max_query_bytes: int = 16384
    max_tokens: int = 500
    max_typename_count: int = 10
    max_inline_fragment_nesting: int = 2
    allow_anonymous_operations: bool = False
    allow_introspection: bool = False
    list_fields: FrozenSet[str] = DEFAULT_LIST_FIELDS
    sensitive_fields: FrozenSet[str] = DEFAULT_SENSITIVE_FIELDS
    field_weights: Dict[str, int] = field(default_factory=lambda: dict(DEFAULT_FIELD_WEIGHTS))


@dataclass(frozen=True)
class OperationMetrics:
    operation_name: str
    operation_type: str
    effective_depth: int
    weighted_complexity: int
    total_fields: int
    max_breadth: int
    total_aliases: int
    max_same_field_aliases: int
    total_directives: int


# ---------------------------------------------------------------------------
# Hand-Written GraphQL Lexer
# ---------------------------------------------------------------------------

SINGLE_CHAR_PUNCTS = frozenset("!$&():=@[]{|}")


def tokenize_graphql(source: str, hard_token_cap: int = 10000) -> List[Token]:
    """Tokenize a GraphQL document string into a stream of Tokens ending with EOF."""
    tokens: List[Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    while i < n:
        ch = source[i]

        # Whitespace, BOM, and insignificant commas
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

        # Line comment '#'
        if ch == "#":
            while i < n and source[i] not in ("\n", "\r"):
                i += 1
                col += 1
            continue

        if len(tokens) >= hard_token_cap:
            raise GraphQLSyntaxError(
                f"Line {line}, Col {col}: Hard lexer token limit ({hard_token_cap}) exceeded"
            )

        # Spread punctuator '...'
        if ch == ".":
            if source[i : i + 3] == "...":
                tokens.append(Token("PUNCT", "...", line, col))
                i += 3
                col += 3
                continue
            raise GraphQLSyntaxError(f"Line {line}, Col {col}: Unexpected '.' (expected '...')")

        # Single-character punctuators
        if ch in SINGLE_CHAR_PUNCTS:
            tokens.append(Token("PUNCT", ch, line, col))
            i += 1
            col += 1
            continue

        # BlockString """...""" or String "..."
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
                    raise GraphQLSyntaxError(f"Line {start_line}, Col {start_col}: Unterminated block string")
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
                        raise GraphQLSyntaxError(f"Line {start_line}, Col {start_col}: Unterminated string literal")
                    if c == "\\":
                        if i + 1 >= n:
                            raise GraphQLSyntaxError(f"Line {start_line}, Col {start_col}: Incomplete escape sequence")
                        nxt = source[i + 1]
                        escape_map = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                        if nxt in escape_map:
                            buf.append(escape_map[nxt])
                            i += 2
                            col += 2
                            continue
                        if nxt == "u" and i + 6 <= n:
                            hex_part = source[i + 2 : i + 6]
                            try:
                                buf.append(chr(int(hex_part, 16)))
                            except ValueError as exc:
                                raise GraphQLSyntaxError(f"Line {line}, Col {col}: Invalid \\u escape") from exc
                            i += 6
                            col += 6
                            continue
                        raise GraphQLSyntaxError(f"Line {line}, Col {col}: Invalid escape '\\{nxt}'")
                    if c == '"':
                        i += 1
                        col += 1
                        closed = True
                        break
                    buf.append(c)
                    i += 1
                    col += 1
                if not closed:
                    raise GraphQLSyntaxError(f"Line {start_line}, Col {start_col}: Unterminated string literal")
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
                    raise GraphQLSyntaxError(f"Line {line}, Col {start_col}: Invalid negative number")
            if source[i] == "0":
                i += 1
                col += 1
                if i < n and source[i].isdigit():
                    raise GraphQLSyntaxError(f"Line {line}, Col {start_col}: Leading zeros forbidden in GraphQL numbers")
            else:
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            if i < n and source[i] == ".":
                is_float = True
                i += 1
                col += 1
                if i >= n or not source[i].isdigit():
                    raise GraphQLSyntaxError(f"Line {line}, Col {start_col}: Fractional part expected after '.'")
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
                    raise GraphQLSyntaxError(f"Line {line}, Col {start_col}: Exponent digits expected")
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            raw_num = source[start_i:i]
            tokens.append(Token("FLOAT" if is_float else "INT", raw_num, line, start_col))
            continue

        # Names ([_A-Za-z][_0-9A-Za-z]*)
        if ch == "_" or ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            start_col = col
            start_i = i
            while i < n and (
                source[i] == "_"
                or ("A" <= source[i] <= "Z")
                or ("a" <= source[i] <= "z")
                or ("0" <= source[i] <= "9")
            ):
                i += 1
                col += 1
            tokens.append(Token("NAME", source[start_i:i], line, start_col))
            continue

        raise GraphQLSyntaxError(f"Line {line}, Col {col}: Unexpected character {ch!r}")

    tokens.append(Token("EOF", "", line, col))
    return tokens


# ---------------------------------------------------------------------------
# Recursive-Descent GraphQL AST Parser
# ---------------------------------------------------------------------------

class RecursiveDescentGraphQLParser:
    """Bounded-recursion GraphQL executable document parser."""

    def __init__(self, tokens: List[Token], byte_length: int, max_parser_depth: int = 128) -> None:
        self.tokens = tokens
        self.byte_length = byte_length
        self.max_parser_depth = max_parser_depth
        self.pos = 0
        self._recursion = 0

    def _peek(self, offset: int = 0) -> Token:
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def _advance(self) -> Token:
        tok = self._peek()
        if tok.kind != "EOF":
            self.pos += 1
        return tok

    def _expect_punct(self, val: str) -> Token:
        tok = self._peek()
        if tok.kind == "PUNCT" and tok.value == val:
            return self._advance()
        raise GraphQLSyntaxError(
            f"Line {tok.line}, Col {tok.col}: Expected punctuator {val!r}, got {tok.kind}({tok.value!r})"
        )

    def _expect_name(self, exact: Optional[str] = None) -> Token:
        tok = self._peek()
        if tok.kind == "NAME" and (exact is None or tok.value == exact):
            return self._advance()
        expected = f"keyword {exact!r}" if exact else "NAME"
        raise GraphQLSyntaxError(
            f"Line {tok.line}, Col {tok.col}: Expected {expected}, got {tok.kind}({tok.value!r})"
        )

    def _enter(self, tok: Token) -> None:
        self._recursion += 1
        if self._recursion > self.max_parser_depth:
            raise GraphQLSyntaxError(
                f"Line {tok.line}, Col {tok.col}: Parser nesting limit ({self.max_parser_depth}) exceeded"
            )

    def _leave(self) -> None:
        self._recursion -= 1

    def parse_document(self) -> DocumentNode:
        operations: List[OperationDefinition] = []
        fragments: Dict[str, FragmentDefinition] = {}

        if self._peek().kind == "EOF":
            raise GraphQLSyntaxError("Empty GraphQL document")

        while self._peek().kind != "EOF":
            tok = self._peek()
            if tok.kind == "PUNCT" and tok.value == "{":
                sel_set = self._parse_selection_set()
                operations.append(
                    OperationDefinition(
                        operation_type="query",
                        name=None,
                        variables=(),
                        directives=(),
                        selection_set=sel_set,
                        line=tok.line,
                    )
                )
            elif tok.kind == "NAME" and tok.value in ("query", "mutation", "subscription"):
                operations.append(self._parse_operation_definition())
            elif tok.kind == "NAME" and tok.value == "fragment":
                frag = self._parse_fragment_definition()
                if frag.name in fragments:
                    raise GraphQLSyntaxError(f"Line {frag.line}: Duplicate fragment definition '{frag.name}'")
                fragments[frag.name] = frag
            else:
                raise GraphQLSyntaxError(
                    f"Line {tok.line}, Col {tok.col}: Unexpected top-level token {tok.kind}({tok.value!r})"
                )

        return DocumentNode(
            operations=tuple(operations),
            fragments=fragments,
            token_count=len(self.tokens) - 1,  # Exclude EOF
            byte_length=self.byte_length,
        )

    def _parse_operation_definition(self) -> OperationDefinition:
        op_tok = self._expect_name()
        op_type = op_tok.value
        name: Optional[str] = None
        if self._peek().kind == "NAME":
            name = self._advance().value
        variables = self._parse_variable_definitions() if self._peek().value == "(" else ()
        directives = self._parse_directives()
        sel_set = self._parse_selection_set()
        return OperationDefinition(
            operation_type=op_type,
            name=name,
            variables=variables,
            directives=directives,
            selection_set=sel_set,
            line=op_tok.line,
        )

    def _parse_variable_definitions(self) -> Tuple[VariableDefinition, ...]:
        self._expect_punct("(")
        defs: List[VariableDefinition] = []
        while not (self._peek().kind == "PUNCT" and self._peek().value == ")"):
            dollar = self._expect_punct("$")
            var_name = self._expect_name().value
            self._expect_punct(":")
            type_name = self._parse_type_ref()
            default_val: Optional[ValueNode] = None
            if self._peek().kind == "PUNCT" and self._peek().value == "=":
                self._advance()
                default_val = self._parse_value()
            directives = self._parse_directives()
            defs.append(
                VariableDefinition(
                    name=var_name,
                    type_name=type_name,
                    default_value=default_val,
                    directives=directives,
                    line=dollar.line,
                )
            )
        self._expect_punct(")")
        return tuple(defs)

    def _parse_type_ref(self) -> str:
        tok = self._peek()
        if tok.kind == "PUNCT" and tok.value == "[":
            self._advance()
            inner = self._parse_type_ref()
            self._expect_punct("]")
            base = f"[{inner}]"
        else:
            base = self._expect_name().value
        if self._peek().kind == "PUNCT" and self._peek().value == "!":
            self._advance()
            return base + "!"
        return base

    def _parse_fragment_definition(self) -> FragmentDefinition:
        frag_tok = self._expect_name("fragment")
        frag_name = self._expect_name().value
        if frag_name == "on":
            raise GraphQLSyntaxError(f"Line {frag_tok.line}: Fragment name cannot be 'on'")
        self._expect_name("on")
        type_cond = self._expect_name().value
        directives = self._parse_directives()
        sel_set = self._parse_selection_set()
        return FragmentDefinition(
            name=frag_name,
            type_condition=type_cond,
            directives=directives,
            selection_set=sel_set,
            line=frag_tok.line,
        )

    def _parse_selection_set(self) -> SelectionSet:
        open_tok = self._expect_punct("{")
        self._enter(open_tok)
        try:
            selections: List[SelectionNode] = []
            while not (self._peek().kind == "PUNCT" and self._peek().value == "}"):
                tok = self._peek()
                if tok.kind == "EOF":
                    raise GraphQLSyntaxError(f"Line {open_tok.line}: Unclosed selection set '{{'")
                if tok.kind == "PUNCT" and tok.value == "...":
                    selections.append(self._parse_fragment_selection())
                elif tok.kind == "NAME":
                    selections.append(self._parse_field())
                else:
                    raise GraphQLSyntaxError(
                        f"Line {tok.line}, Col {tok.col}: Invalid selection token {tok.kind}({tok.value!r})"
                    )
            if not selections:
                raise GraphQLSyntaxError(f"Line {open_tok.line}: Empty selection set '{{}}'")
            self._expect_punct("}")
            return SelectionSet(selections=tuple(selections), line=open_tok.line)
        finally:
            self._leave()

    def _parse_field(self) -> FieldNode:
        first_tok = self._expect_name()
        alias: Optional[str] = None
        if self._peek().kind == "PUNCT" and self._peek().value == ":":
            self._advance()
            alias = first_tok.value
            field_name = self._expect_name().value
        else:
            field_name = first_tok.value

        args = self._parse_arguments() if (self._peek().kind == "PUNCT" and self._peek().value == "(") else ()
        directives = self._parse_directives()
        sel_set: Optional[SelectionSet] = None
        if self._peek().kind == "PUNCT" and self._peek().value == "{":
            sel_set = self._parse_selection_set()

        return FieldNode(
            name=field_name,
            alias=alias,
            arguments=args,
            directives=directives,
            selection_set=sel_set,
            line=first_tok.line,
        )

    def _parse_fragment_selection(self) -> InlineFragmentNode | FragmentSpreadNode:
        spread_tok = self._expect_punct("...")
        nxt = self._peek()
        if nxt.kind == "NAME" and nxt.value == "on":
            self._advance()
            type_cond = self._expect_name().value
            directives = self._parse_directives()
            sel_set = self._parse_selection_set()
            return InlineFragmentNode(
                type_condition=type_cond,
                directives=directives,
                selection_set=sel_set,
                line=spread_tok.line,
            )
        if nxt.kind == "PUNCT" and nxt.value in ("@", "{"):
            directives = self._parse_directives()
            sel_set = self._parse_selection_set()
            return InlineFragmentNode(
                type_condition=None,
                directives=directives,
                selection_set=sel_set,
                line=spread_tok.line,
            )
        frag_name = self._expect_name().value
        directives = self._parse_directives()
        return FragmentSpreadNode(name=frag_name, directives=directives, line=spread_tok.line)

    def _parse_arguments(self) -> Tuple[ArgumentNode, ...]:
        self._expect_punct("(")
        args: List[ArgumentNode] = []
        while not (self._peek().kind == "PUNCT" and self._peek().value == ")"):
            name_tok = self._expect_name()
            self._expect_punct(":")
            val = self._parse_value()
            args.append(ArgumentNode(name=name_tok.value, value=val, line=name_tok.line))
        self._expect_punct(")")
        return tuple(args)

    def _parse_directives(self) -> Tuple[DirectiveNode, ...]:
        dirs: List[DirectiveNode] = []
        while self._peek().kind == "PUNCT" and self._peek().value == "@":
            at_tok = self._advance()
            name = self._expect_name().value
            args = self._parse_arguments() if (self._peek().kind == "PUNCT" and self._peek().value == "(") else ()
            dirs.append(DirectiveNode(name=name, arguments=args, line=at_tok.line))
        return tuple(dirs)

    def _parse_value(self) -> ValueNode:
        tok = self._peek()
        self._enter(tok)
        try:
            if tok.kind == "PUNCT" and tok.value == "$":
                self._advance()
                vname = self._expect_name().value
                return ValueNode("VARIABLE", vname, tok.line)
            if tok.kind == "INT":
                self._advance()
                return ValueNode("INT", int(tok.value), tok.line)
            if tok.kind == "FLOAT":
                self._advance()
                return ValueNode("FLOAT", float(tok.value), tok.line)
            if tok.kind == "STRING":
                self._advance()
                return ValueNode("STRING", tok.value, tok.line)
            if tok.kind == "NAME":
                self._advance()
                if tok.value == "true":
                    return ValueNode("BOOL", True, tok.line)
                if tok.value == "false":
                    return ValueNode("BOOL", False, tok.line)
                if tok.value == "null":
                    return ValueNode("NULL", None, tok.line)
                return ValueNode("ENUM", tok.value, tok.line)
            if tok.kind == "PUNCT" and tok.value == "[":
                self._advance()
                items: List[ValueNode] = []
                while not (self._peek().kind == "PUNCT" and self._peek().value == "]"):
                    items.append(self._parse_value())
                self._expect_punct("]")
                return ValueNode("LIST", tuple(items), tok.line)
            if tok.kind == "PUNCT" and tok.value == "{":
                self._advance()
                obj: Dict[str, ValueNode] = {}
                while not (self._peek().kind == "PUNCT" and self._peek().value == "}"):
                    k = self._expect_name().value
                    self._expect_punct(":")
                    obj[k] = self._parse_value()
                self._expect_punct("}")
                return ValueNode("OBJECT", obj, tok.line)
            raise GraphQLSyntaxError(
                f"Line {tok.line}, Col {tok.col}: Expected value, got {tok.kind}({tok.value!r})"
            )
        finally:
            self._leave()


def parse_graphql(source: str, max_parser_depth: int = 128) -> DocumentNode:
    """Lex and parse a GraphQL query document into an AST DocumentNode."""
    byte_len = len(source.encode("utf-8"))
    tokens = tokenize_graphql(source)
    parser = RecursiveDescentGraphQLParser(tokens, byte_len, max_parser_depth=max_parser_depth)
    return parser.parse_document()


# ---------------------------------------------------------------------------
# Three-Color DFS Circular Fragment Cycle Detector
# ---------------------------------------------------------------------------

def _collect_spreads_in_selection_set(sel_set: SelectionSet, out: Set[str]) -> None:
    for sel in sel_set.selections:
        if isinstance(sel, FragmentSpreadNode):
            out.add(sel.name)
        elif isinstance(sel, InlineFragmentNode):
            _collect_spreads_in_selection_set(sel.selection_set, out)
        elif isinstance(sel, FieldNode) and sel.selection_set is not None:
            _collect_spreads_in_selection_set(sel.selection_set, out)


def detect_fragment_cycles(doc: DocumentNode) -> List[List[str]]:
    """Detect all fragment dependency cycles using Three-Color DFS (WHITE/GRAY/BLACK)."""
    WHITE, GRAY, BLACK = 0, 1, 2
    graph: Dict[str, List[str]] = {}
    for fname, fdef in doc.fragments.items():
        refs: Set[str] = set()
        _collect_spreads_in_selection_set(fdef.selection_set, refs)
        graph[fname] = sorted(r for r in refs if r in doc.fragments)

    color: Dict[str, int] = {fname: WHITE for fname in doc.fragments}
    stack: List[str] = []
    cycles: List[List[str]] = []
    seen_canonical: Set[Tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        color[node] = GRAY
        stack.append(node)
        for nxt in graph.get(node, ()):
            if color[nxt] == GRAY:
                idx = stack.index(nxt)
                cycle = stack[idx:] + [nxt]
                canonical = tuple(sorted(set(cycle[:-1])))
                if canonical not in seen_canonical:
                    seen_canonical.add(canonical)
                    cycles.append(cycle)
            elif color[nxt] == WHITE:
                dfs(nxt)
        stack.pop()
        color[node] = BLACK

    for fname in sorted(doc.fragments):
        if color[fname] == WHITE:
            dfs(fname)

    return cycles


# ---------------------------------------------------------------------------
# GraphQL Complexity & Security Auditor (20 Rules: GQL-001..GQL-020)
# ---------------------------------------------------------------------------

class GraphQLComplexityAuditor:
    """Zero-dependency GraphQL AST security and weighted complexity auditor."""

    def __init__(self, config: Optional[ComplexityConfig] = None) -> None:
        self.config = config or ComplexityConfig()

    def _emit(
        self,
        findings: List[AuditFinding],
        rule_id: str,
        message: str,
        resource: str,
        file_path: str,
        line: int,
    ) -> None:
        meta = GQL_RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                category=meta["category"],
                resource=resource,
                file_path=file_path,
                line=line,
                message=message,
                remediation=meta["remediation"],
            )
        )

    def audit_query(
        self,
        source: str,
        file_path: str = "<memory>",
        variables: Optional[Dict[str, Any]] = None,
    ) -> Tuple[List[AuditFinding], List[OperationMetrics]]:
        """Parse and audit a GraphQL document against GQL-001..GQL-020."""
        doc = parse_graphql(source)
        findings: List[AuditFinding] = []
        metrics_list: List[OperationMetrics] = []
        runtime_vars = variables or {}
        cfg = self.config

        # GQL-017: Oversized query bytes / token flood
        if doc.byte_length > cfg.max_query_bytes or doc.token_count > cfg.max_tokens:
            self._emit(
                findings,
                "GQL-017",
                (
                    f"GraphQL document size ({doc.byte_length} bytes, {doc.token_count} tokens) "
                    f"exceeds limits ({cfg.max_query_bytes} bytes, {cfg.max_tokens} tokens)."
                ),
                "GraphQL/Document",
                file_path,
                1,
            )

        # GQL-003: Circular fragment cycle detection (Three-Color DFS)
        cycles = detect_fragment_cycles(doc)
        cyclic_fragments: Set[str] = set()
        for cycle in cycles:
            cyclic_fragments.update(cycle)
            cycle_str = " -> ".join(cycle)
            first_line = doc.fragments[cycle[0]].line
            self._emit(
                findings,
                "GQL-003",
                f"Circular fragment dependency cycle detected: {cycle_str}.",
                f"Fragment/{cycle[0]}",
                file_path,
                first_line,
            )

        # GQL-007: Multi-operation batching / stacking
        if len(doc.operations) > cfg.max_operations:
            self._emit(
                findings,
                "GQL-007",
                f"Document stacks {len(doc.operations)} operations (maximum allowed: {cfg.max_operations}).",
                "GraphQL/Document",
                file_path,
                doc.operations[cfg.max_operations].line,
            )

        used_fragments: Set[str] = set()
        typename_count = 0
        total_doc_directives = 0

        for idx, op in enumerate(doc.operations):
            op_label = op.name or f"<anonymous_{op.operation_type}_{idx}>"
            resource = f"{op.operation_type}/{op_label}"

            # GQL-008: Anonymous operation governance
            if not op.name and not cfg.allow_anonymous_operations:
                self._emit(
                    findings,
                    "GQL-008",
                    f"Anonymous {op.operation_type} operation lacks an explicit operation name.",
                    resource,
                    file_path,
                    op.line,
                )

            # Build effective variable default map for multiplier resolution
            var_map: Dict[str, Any] = {}
            for vdef in op.variables:
                if vdef.default_value is not None:
                    var_map[vdef.name] = vdef.default_value.value
                    # GQL-018: Hardcoded secret in variable default
                    if vdef.name.lower() in ("password", "secret", "apikey", "token", "privatekey"):
                        if vdef.default_value.kind == "STRING" and str(vdef.default_value.value):
                            self._emit(
                                findings,
                                "GQL-018",
                                f"Variable '${vdef.name}' embeds a hardcoded literal default secret.",
                                resource,
                                file_path,
                                vdef.line,
                            )
                self._check_directives(vdef.directives, resource, file_path, findings)
                total_doc_directives += len(vdef.directives)
            var_map.update(runtime_vars)

            # Operation-level directives
            self._check_directives(op.directives, resource, file_path, findings)
            op_directives = len(op.directives)

            # GQL-015: Mutation aliasing / multi-mutation batching
            if op.operation_type == "mutation":
                root_fields = self._expand_top_level_fields(op.selection_set, doc.fragments, cyclic_fragments)
                if len(root_fields) > 1 or any(f.alias is not None for f in root_fields):
                    self._emit(
                        findings,
                        "GQL-015",
                        (
                            f"Mutation '{op_label}' executes {len(root_fields)} root fields "
                            f"(or uses root mutation aliasing), enabling rate-limit bypass."
                        ),
                        resource,
                        file_path,
                        op.line,
                    )

            # GQL-016: Subscription scoping check
            if op.operation_type == "subscription":
                root_fields = self._expand_top_level_fields(op.selection_set, doc.fragments, cyclic_fragments)
                for rf in root_fields:
                    if len(rf.arguments) == 0:
                        self._emit(
                            findings,
                            "GQL-016",
                            f"Subscription root field '{rf.name}' lacks scoping filter arguments.",
                            resource,
                            file_path,
                            rf.line,
                        )

            # Walk selection tree for depth, complexity, aliases, breadth, pagination, security rules
            state: Dict[str, Any] = {
                "max_depth": 0,
                "total_fields": 0,
                "max_breadth": 0,
                "total_aliases": 0,
                "field_alias_counts": {},
                "op_directives": op_directives,
                "typename_count": 0,
                "reported_undefined_frags": set(),
            }

            total_cost = self._analyze_selection_set(
                sel_set=op.selection_set,
                depth=1,
                inline_frag_depth=0,
                doc=doc,
                cyclic_fragments=cyclic_fragments,
                active_frags=set(),
                used_fragments=used_fragments,
                var_map=var_map,
                resource=resource,
                file_path=file_path,
                findings=findings,
                state=state,
            )

            typename_count += state["typename_count"]
            total_doc_directives += state["op_directives"]
            max_same_alias = max(state["field_alias_counts"].values(), default=0)

            metrics = OperationMetrics(
                operation_name=op_label,
                operation_type=op.operation_type,
                effective_depth=state["max_depth"],
                weighted_complexity=total_cost,
                total_fields=state["total_fields"],
                max_breadth=state["max_breadth"],
                total_aliases=state["total_aliases"],
                max_same_field_aliases=max_same_alias,
                total_directives=state["op_directives"],
            )
            metrics_list.append(metrics)

            # GQL-001: Max nesting depth
            if metrics.effective_depth > cfg.max_depth:
                self._emit(
                    findings,
                    "GQL-001",
                    f"Operation '{op_label}' effective nesting depth {metrics.effective_depth} exceeds max_depth={cfg.max_depth}.",
                    resource,
                    file_path,
                    op.line,
                )

            # GQL-016: Subscription depth limit
            if op.operation_type == "subscription" and metrics.effective_depth > cfg.max_subscription_depth:
                self._emit(
                    findings,
                    "GQL-016",
                    f"Subscription '{op_label}' depth {metrics.effective_depth} exceeds strict subscription cap ({cfg.max_subscription_depth}).",
                    resource,
                    file_path,
                    op.line,
                )

            # GQL-002: Weighted complexity budget
            if metrics.weighted_complexity > cfg.max_complexity:
                self._emit(
                    findings,
                    "GQL-002",
                    f"Operation '{op_label}' weighted complexity {metrics.weighted_complexity} exceeds budget max_complexity={cfg.max_complexity}.",
                    resource,
                    file_path,
                    op.line,
                )

            # GQL-004: Alias amplification
            if metrics.max_same_field_aliases > cfg.max_same_field_aliases or metrics.total_aliases > cfg.max_total_aliases:
                self._emit(
                    findings,
                    "GQL-004",
                    (
                        f"Operation '{op_label}' exhibits alias amplification: "
                        f"total_aliases={metrics.total_aliases} (max {cfg.max_total_aliases}), "
                        f"max_same_field_aliases={metrics.max_same_field_aliases} (max {cfg.max_same_field_aliases})."
                    ),
                    resource,
                    file_path,
                    op.line,
                )

            # GQL-012: Breadth / total expanded field explosion
            if metrics.max_breadth > cfg.max_breadth or metrics.total_fields > cfg.max_total_fields:
                self._emit(
                    findings,
                    "GQL-012",
                    (
                        f"Operation '{op_label}' selection breadth/size exceeds bounds: "
                        f"max_breadth={metrics.max_breadth} (max {cfg.max_breadth}), "
                        f"total_fields={metrics.total_fields} (max {cfg.max_total_fields})."
                    ),
                    resource,
                    file_path,
                    op.line,
                )

        # GQL-006: Excessive __typename probing
        if typename_count > cfg.max_typename_count:
            self._emit(
                findings,
                "GQL-006",
                f"Document selects '__typename' {typename_count} times (limit: {cfg.max_typename_count}).",
                "GraphQL/Document",
                file_path,
                1,
            )

        # GQL-009: Total directives across document
        if total_doc_directives > cfg.max_total_directives:
            self._emit(
                findings,
                "GQL-009",
                f"Document contains {total_doc_directives} total directives (limit: {cfg.max_total_directives}).",
                "GraphQL/Document",
                file_path,
                1,
            )

        # GQL-014: Unused / orphaned fragment definitions
        for fname, fdef in doc.fragments.items():
            if fname not in used_fragments and fname not in cyclic_fragments:
                self._emit(
                    findings,
                    "GQL-014",
                    f"Fragment '{fname}' is defined but never referenced by any operation.",
                    f"Fragment/{fname}",
                    file_path,
                    fdef.line,
                )

        return findings, metrics_list

    def _expand_top_level_fields(
        self,
        sel_set: SelectionSet,
        fragments: Dict[str, FragmentDefinition],
        cyclic_fragments: Set[str],
        visited: Optional[Set[str]] = None,
    ) -> List[FieldNode]:
        seen = set() if visited is None else set(visited)
        fields: List[FieldNode] = []
        for sel in sel_set.selections:
            if isinstance(sel, FieldNode):
                fields.append(sel)
            elif isinstance(sel, InlineFragmentNode):
                fields.extend(self._expand_top_level_fields(sel.selection_set, fragments, cyclic_fragments, seen))
            elif isinstance(sel, FragmentSpreadNode):
                if sel.name in fragments and sel.name not in cyclic_fragments and sel.name not in seen:
                    seen.add(sel.name)
                    fields.extend(
                        self._expand_top_level_fields(
                            fragments[sel.name].selection_set, fragments, cyclic_fragments, seen
                        )
                    )
        return fields

    def _check_directives(
        self,
        directives: Tuple[DirectiveNode, ...],
        resource: str,
        file_path: str,
        findings: List[AuditFinding],
    ) -> None:
        cfg = self.config
        if not directives:
            return
        if len(directives) > cfg.max_directives_per_node:
            self._emit(
                findings,
                "GQL-009",
                f"AST node attaches {len(directives)} directives (max per node: {cfg.max_directives_per_node}).",
                resource,
                file_path,
                directives[0].line,
            )
        seen_names: Set[str] = set()
        for d in directives:
            if d.name in NON_REPEATABLE_DIRECTIVES and d.name in seen_names:
                self._emit(
                    findings,
                    "GQL-009",
                    f"Duplicate non-repeatable directive '@{d.name}' stacked on the same node.",
                    resource,
                    file_path,
                    d.line,
                )
            seen_names.add(d.name)

            # GQL-020: @defer / @stream incremental delivery guard
            if d.name in ("defer", "stream"):
                arg_names = {a.name for a in d.arguments}
                if d.name == "stream" and "initialCount" not in arg_names:
                    self._emit(
                        findings,
                        "GQL-020",
                        "Directive '@stream' lacks bounded 'initialCount' control.",
                        resource,
                        file_path,
                        d.line,
                    )
                elif d.name == "defer" and "if" not in arg_names:
                    self._emit(
                        findings,
                        "GQL-020",
                        "Directive '@defer' lacks explicit conditional 'if' guard.",
                        resource,
                        file_path,
                        d.line,
                    )

    def _analyze_selection_set(
        self,
        sel_set: SelectionSet,
        depth: int,
        inline_frag_depth: int,
        doc: DocumentNode,
        cyclic_fragments: Set[str],
        active_frags: Set[str],
        used_fragments: Set[str],
        var_map: Dict[str, Any],
        resource: str,
        file_path: str,
        findings: List[AuditFinding],
        state: Dict[str, Any],
    ) -> int:
        cfg = self.config
        direct_field_count = sum(1 for s in sel_set.selections if isinstance(s, FieldNode))
        if direct_field_count > state["max_breadth"]:
            state["max_breadth"] = direct_field_count

        total_cost = 0
        for sel in sel_set.selections:
            if isinstance(sel, FieldNode):
                state["total_fields"] += 1
                if depth > state["max_depth"]:
                    state["max_depth"] = depth

                self._check_directives(sel.directives, resource, file_path, findings)
                state["op_directives"] += len(sel.directives)

                # Alias tracking
                if sel.alias is not None:
                    state["total_aliases"] += 1
                    counts = state["field_alias_counts"]
                    counts[sel.name] = counts.get(sel.name, 0) + 1

                # GQL-005: Introspection fields
                if sel.name in ("__schema", "__type") and not cfg.allow_introspection:
                    self._emit(
                        findings,
                        "GQL-005",
                        f"Introspection field '{sel.name}' is forbidden in production GraphQL queries.",
                        resource,
                        file_path,
                        sel.line,
                    )

                # GQL-006: __typename counter
                if sel.name == "__typename":
                    state["typename_count"] += 1

                # GQL-018: Sensitive field or secret literal argument
                if sel.name in cfg.sensitive_fields:
                    self._emit(
                        findings,
                        "GQL-018",
                        f"Query requests sensitive/privileged field '{sel.name}'.",
                        resource,
                        file_path,
                        sel.line,
                    )
                for arg in sel.arguments:
                    if arg.name.lower() in ("password", "secret", "apikey", "token", "privatekey"):
                        if arg.value.kind == "STRING" and str(arg.value.value):
                            self._emit(
                                findings,
                                "GQL-018",
                                f"Field '{sel.name}' passes hardcoded literal secret in argument '{arg.name}'.",
                                resource,
                                file_path,
                                arg.line,
                            )

                # Pagination extraction & GQL-010 / GQL-011
                multiplier = 1
                found_page_arg = False
                for arg in sel.arguments:
                    if arg.name in PAGINATION_ARG_NAMES:
                        found_page_arg = True
                        resolved_num = self._resolve_numeric_arg(arg.value, var_map)
                        if resolved_num is not None:
                            if resolved_num <= 0 or resolved_num > cfg.max_page_size:
                                self._emit(
                                    findings,
                                    "GQL-011",
                                    (
                                        f"Field '{sel.name}' pagination argument '{arg.name}={resolved_num}' "
                                        f"is outside safe bounds 1..{cfg.max_page_size}."
                                    ),
                                    resource,
                                    file_path,
                                    arg.line,
                                )
                            multiplier = max(1, resolved_num)
                        else:
                            multiplier = cfg.default_unbounded_list_multiplier

                if sel.name in cfg.list_fields and not found_page_arg:
                    self._emit(
                        findings,
                        "GQL-010",
                        f"List field '{sel.name}' lacks an explicit pagination bound (first/last/limit/take/pageSize).",
                        resource,
                        file_path,
                        sel.line,
                    )
                    multiplier = cfg.default_unbounded_list_multiplier

                base_cost = cfg.field_weights.get(sel.name, 1)
                child_cost = 0
                if sel.selection_set is not None:
                    child_cost = self._analyze_selection_set(
                        sel_set=sel.selection_set,
                        depth=depth + 1,
                        inline_frag_depth=0,
                        doc=doc,
                        cyclic_fragments=cyclic_fragments,
                        active_frags=active_frags,
                        used_fragments=used_fragments,
                        var_map=var_map,
                        resource=resource,
                        file_path=file_path,
                        findings=findings,
                        state=state,
                    )

                if sel.name in cfg.list_fields or found_page_arg:
                    total_cost += base_cost + multiplier * max(1, child_cost)
                else:
                    total_cost += base_cost + child_cost

            elif isinstance(sel, InlineFragmentNode):
                self._check_directives(sel.directives, resource, file_path, findings)
                state["op_directives"] += len(sel.directives)
                next_inline_depth = inline_frag_depth + 1
                if next_inline_depth > cfg.max_inline_fragment_nesting:
                    self._emit(
                        findings,
                        "GQL-019",
                        (
                            f"Inline fragment nesting depth {next_inline_depth} exceeds maximum "
                            f"({cfg.max_inline_fragment_nesting}), obscuring query AST."
                        ),
                        resource,
                        file_path,
                        sel.line,
                    )
                total_cost += self._analyze_selection_set(
                    sel_set=sel.selection_set,
                    depth=depth,
                    inline_frag_depth=next_inline_depth,
                    doc=doc,
                    cyclic_fragments=cyclic_fragments,
                    active_frags=active_frags,
                    used_fragments=used_fragments,
                    var_map=var_map,
                    resource=resource,
                    file_path=file_path,
                    findings=findings,
                    state=state,
                )

            elif isinstance(sel, FragmentSpreadNode):
                self._check_directives(sel.directives, resource, file_path, findings)
                state["op_directives"] += len(sel.directives)
                if sel.name not in doc.fragments:
                    if sel.name not in state["reported_undefined_frags"]:
                        state["reported_undefined_frags"].add(sel.name)
                        self._emit(
                            findings,
                            "GQL-013",
                            f"Fragment spread '...{sel.name}' references an undefined fragment.",
                            resource,
                            file_path,
                            sel.line,
                        )
                    continue
                used_fragments.add(sel.name)
                if sel.name in cyclic_fragments or sel.name in active_frags:
                    continue
                fdef = doc.fragments[sel.name]
                self._check_directives(fdef.directives, f"Fragment/{fdef.name}", file_path, findings)
                state["op_directives"] += len(fdef.directives)
                next_active = set(active_frags)
                next_active.add(sel.name)
                total_cost += self._analyze_selection_set(
                    sel_set=fdef.selection_set,
                    depth=depth,
                    inline_frag_depth=inline_frag_depth,
                    doc=doc,
                    cyclic_fragments=cyclic_fragments,
                    active_frags=next_active,
                    used_fragments=used_fragments,
                    var_map=var_map,
                    resource=resource,
                    file_path=file_path,
                    findings=findings,
                    state=state,
                )

        return total_cost

    @staticmethod
    def _resolve_numeric_arg(val: ValueNode, var_map: Dict[str, Any]) -> Optional[int]:
        if val.kind == "INT":
            return int(val.value)
        if val.kind == "VARIABLE":
            bound = var_map.get(str(val.value))
            if isinstance(bound, int) and not isinstance(bound, bool):
                return bound
        return None
