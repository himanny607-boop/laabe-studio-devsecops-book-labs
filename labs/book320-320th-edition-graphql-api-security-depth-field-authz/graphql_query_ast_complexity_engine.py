#!/usr/bin/env python3
"""
Zero-Dependency GraphQL Lexer, Recursive-Descent Query AST Parser, Depth Limit,
Alias Cap, Circular Fragment Detector, Cost Analyzer & Persisted Query Verifier
Book 320 (320th Milestone Edition / Lab #113) — Pure Python 3.11+ stdlib.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOKEN_SPEC = [
    ("COMMENT", r"#[^\n]*"),
    ("SPREAD", r"\.\.\."),
    ("STRING", r'"(?:\\.|[^"\\])*"'),
    ("FLOAT", r"-?\d+\.\d+"),
    ("INT", r"-?\d+"),
    ("NAME", r"[A-Za-z_][A-Za-z0-9_]*"),
    ("PUNCT", r"[{}()\[\]:@=!$|]"),
    ("SKIP", r"[ \t\r\n,]+"),
]
TOKEN_REGEX = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC))


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int


def lex_graphql(query: str, max_tokens: int = 2000) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    n = len(query)
    while pos < n:
        m = TOKEN_REGEX.match(query, pos)
        if not m:
            raise ValueError(f"Unexpected character '{query[pos]}' at position {pos}")
        kind = m.lastgroup or ""
        val = m.group()
        pos = m.end()
        if kind in ("SKIP", "COMMENT"):
            continue
        tokens.append(Token(kind, val, m.start()))
        if len(tokens) > max_tokens:
            raise ValueError(f"Token budget exceeded (>{max_tokens} tokens)")
    return tokens


@dataclass
class FieldNode:
    name: str
    alias: Optional[str] = None
    arguments: Dict[str, Any] = field(default_factory=dict)
    directives: List[str] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)


@dataclass
class FragmentSpreadNode:
    name: str
    directives: List[str] = field(default_factory=list)


@dataclass
class InlineFragmentNode:
    type_condition: Optional[str]
    directives: List[str] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)


@dataclass
class OperationNode:
    op_type: str
    name: Optional[str]
    directives: List[str] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)


@dataclass
class FragmentDefNode:
    name: str
    type_condition: str
    directives: List[str] = field(default_factory=list)
    selections: List[Any] = field(default_factory=list)


@dataclass
class DocumentNode:
    operations: List[OperationNode]
    fragments: Dict[str, FragmentDefNode]
    token_count: int


class GraphQLParser:
    def __init__(self, tokens: List[Token]) -> None:
        self.tokens = tokens
        self.idx = 0

    def peek(self, offset: int = 0) -> Optional[Token]:
        j = self.idx + offset
        return self.tokens[j] if 0 <= j < len(self.tokens) else None

    def consume(self, kind: Optional[str] = None, value: Optional[str] = None) -> Token:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of GraphQL document")
        if kind and tok.kind != kind:
            raise ValueError(f"Expected {kind}, got {tok.kind} ('{tok.value}') at {tok.pos}")
        if value and tok.value != value:
            raise ValueError(f"Expected '{value}', got '{tok.value}' at {tok.pos}")
        self.idx += 1
        return tok

    def parse_document(self) -> DocumentNode:
        ops: List[OperationNode] = []
        frags: Dict[str, FragmentDefNode] = {}
        while self.peek() is not None:
            tok = self.peek()
            assert tok is not None
            if tok.kind == "PUNCT" and tok.value == "{":
                sels = self.parse_selection_set()
                ops.append(OperationNode("query", None, [], sels))
            elif tok.kind == "NAME" and tok.value in ("query", "mutation", "subscription"):
                ops.append(self.parse_operation())
            elif tok.kind == "NAME" and tok.value == "fragment":
                fdef = self.parse_fragment_def()
                if fdef.name in frags:
                    raise ValueError(f"Duplicate fragment definition '{fdef.name}'")
                frags[fdef.name] = fdef
            else:
                raise ValueError(f"Unexpected top-level token '{tok.value}' at {tok.pos}")
        if not ops:
            raise ValueError("GraphQL document contains no executable operation")
        return DocumentNode(ops, frags, len(self.tokens))

    def parse_operation(self) -> OperationNode:
        op_type = self.consume("NAME").value
        name: Optional[str] = None
        nxt = self.peek()
        if nxt and nxt.kind == "NAME":
            name = self.consume("NAME").value
        if self.peek() and self.peek().value == "(":
            self.skip_balanced("(", ")")
        dirs = self.parse_directives()
        sels = self.parse_selection_set()
        return OperationNode(op_type, name, dirs, sels)

    def parse_fragment_def(self) -> FragmentDefNode:
        self.consume("NAME", "fragment")
        name = self.consume("NAME").value
        self.consume("NAME", "on")
        type_cond = self.consume("NAME").value
        dirs = self.parse_directives()
        sels = self.parse_selection_set()
        return FragmentDefNode(name, type_cond, dirs, sels)

    def skip_balanced(self, open_ch: str, close_ch: str) -> None:
        self.consume("PUNCT", open_ch)
        depth = 1
        while depth > 0:
            t = self.consume()
            if t.kind == "PUNCT" and t.value == open_ch:
                depth += 1
            elif t.kind == "PUNCT" and t.value == close_ch:
                depth -= 1

    def parse_directives(self) -> List[str]:
        dirs: List[str] = []
        while self.peek() and self.peek().value == "@":
            self.consume("PUNCT", "@")
            dname = self.consume("NAME").value
            if self.peek() and self.peek().value == "(":
                self.parse_arguments()
            dirs.append(dname)
        return dirs

    def parse_value(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected EOF parsing value")
        if tok.kind == "INT":
            self.consume()
            return int(tok.value)
        if tok.kind == "FLOAT":
            self.consume()
            return float(tok.value)
        if tok.kind == "STRING":
            self.consume()
            return tok.value[1:-1]
        if tok.kind == "PUNCT" and tok.value == "$":
            self.consume()
            vname = self.consume("NAME").value
            return f"${vname}"
        if tok.kind == "NAME":
            self.consume()
            if tok.value == "true":
                return True
            if tok.value == "false":
                return False
            if tok.value == "null":
                return None
            return tok.value
        if tok.kind == "PUNCT" and tok.value == "[":
            self.consume("PUNCT", "[")
            arr = []
            while self.peek() and self.peek().value != "]":
                arr.append(self.parse_value())
            self.consume("PUNCT", "]")
            return arr
        if tok.kind == "PUNCT" and tok.value == "{":
            self.consume("PUNCT", "{")
            obj: Dict[str, Any] = {}
            while self.peek() and self.peek().value != "}":
                k = self.consume("NAME").value
                self.consume("PUNCT", ":")
                obj[k] = self.parse_value()
            self.consume("PUNCT", "}")
            return obj
        raise ValueError(f"Unsupported value token '{tok.value}' at {tok.pos}")

    def parse_arguments(self) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        self.consume("PUNCT", "(")
        while self.peek() and self.peek().value != ")":
            aname = self.consume("NAME").value
            self.consume("PUNCT", ":")
            args[aname] = self.parse_value()
        self.consume("PUNCT", ")")
        return args

    def parse_selection_set(self) -> List[Any]:
        self.consume("PUNCT", "{")
        sels: List[Any] = []
        while self.peek() and self.peek().value != "}":
            tok = self.peek()
            assert tok is not None
            if tok.kind == "SPREAD":
                self.consume("SPREAD")
                nxt = self.peek()
                if nxt and nxt.kind == "NAME" and nxt.value == "on":
                    self.consume("NAME", "on")
                    tcond = self.consume("NAME").value
                    dirs = self.parse_directives()
                    sub = self.parse_selection_set()
                    sels.append(InlineFragmentNode(tcond, dirs, sub))
                elif nxt and nxt.kind == "PUNCT" and nxt.value in ("{", "@"):
                    dirs = self.parse_directives()
                    sub = self.parse_selection_set()
                    sels.append(InlineFragmentNode(None, dirs, sub))
                else:
                    fname = self.consume("NAME").value
                    dirs = self.parse_directives()
                    sels.append(FragmentSpreadNode(fname, dirs))
            else:
                first = self.consume("NAME").value
                alias: Optional[str] = None
                if self.peek() and self.peek().value == ":":
                    self.consume("PUNCT", ":")
                    alias = first
                    name = self.consume("NAME").value
                else:
                    name = first
                args = self.parse_arguments() if (self.peek() and self.peek().value == "(") else {}
                dirs = self.parse_directives()
                sub = self.parse_selection_set() if (self.peek() and self.peek().value == "{") else []
                sels.append(FieldNode(name=name, alias=alias, arguments=args, directives=dirs, selections=sub))
        self.consume("PUNCT", "}")
        return sels


@dataclass(frozen=True)
class QuerySecurityDecision:
    allowed: bool
    reason: str
    violation_code: Optional[str]
    depth: int
    complexity: int
    alias_count: int
    directive_count: int
    token_count: int
    operation_types: Tuple[str, ...]
    field_paths: Tuple[str, ...]
    sha256_hash: str


class GraphQLQuerySecurityAnalyzer:
    """
    Production GraphQL static query security gate enforcing:
    - Introspection ban (__schema, __type, __typename optional)
    - Strict max_depth, max_complexity (with list pagination multipliers), max_aliases, max_directives, max_tokens
    - Circular fragment cycle detection & unknown fragment rejection
    - Pagination cap enforcement (first/last/limit <= max_page_size)
    - Optional Persisted Query SHA-256 strict allowlist
    """

    def __init__(
        self,
        *,
        max_depth: int = 6,
        max_complexity: int = 500,
        max_aliases: int = 10,
        max_directives: int = 8,
        max_tokens: int = 1000,
        max_page_size: int = 50,
        allow_introspection: bool = False,
        field_weights: Optional[Dict[str, int]] = None,
        persisted_allowlist: Optional[Set[str]] = None,
    ) -> None:
        self.max_depth = max_depth
        self.max_complexity = max_complexity
        self.max_aliases = max_aliases
        self.max_directives = max_directives
        self.max_tokens = max_tokens
        self.max_page_size = max_page_size
        self.allow_introspection = allow_introspection
        self.field_weights = dict(field_weights or {})
        self.persisted_allowlist = set(persisted_allowlist) if persisted_allowlist is not None else None

    @staticmethod
    def hash_query(query: str) -> str:
        normalized = " ".join(query.split())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    def analyze(self, query: str, variables: Optional[Dict[str, Any]] = None) -> QuerySecurityDecision:
        qhash = self.hash_query(query)
        vars_map = dict(variables or {})

        if self.persisted_allowlist is not None and qhash not in self.persisted_allowlist:
            return QuerySecurityDecision(
                False, "Query SHA-256 not present in persisted query allowlist", "PERSISTED_QUERY_DENIED",
                0, 0, 0, 0, 0, (), (), qhash,
            )

        try:
            tokens = lex_graphql(query, max_tokens=self.max_tokens)
            doc = GraphQLParser(tokens).parse_document()
        except ValueError as exc:
            code = "TOKEN_LIMIT_EXCEEDED" if "Token budget" in str(exc) else "PARSE_ERROR"
            return QuerySecurityDecision(False, str(exc), code, 0, 0, 0, 0, 0, (), (), qhash)

        alias_count = 0
        directive_count = 0
        max_seen_depth = 0
        total_complexity = 0
        field_paths: List[str] = []
        introspection_hit: Optional[str] = None
        pagination_violation: Optional[str] = None

        def resolve_arg_int(raw_val: Any) -> Optional[int]:
            if isinstance(raw_val, int):
                return raw_val
            if isinstance(raw_val, str) and raw_val.startswith("$"):
                v = vars_map.get(raw_val[1:])
                return v if isinstance(v, int) else None
            return None

        def walk_selections(sels: List[Any], depth: int, prefix: str, active_frags: Set[str]) -> int:
            nonlocal alias_count, directive_count, max_seen_depth, introspection_hit, pagination_violation
            cost_sum = 0
            for node in sels:
                if isinstance(node, FieldNode):
                    directive_count += len(node.directives)
                    if node.alias is not None:
                        alias_count += 1
                    cur_depth = depth + 1
                    if cur_depth > max_seen_depth:
                        max_seen_depth = cur_depth
                    fpath = f"{prefix}.{node.name}" if prefix else node.name
                    field_paths.append(fpath)

                    if not self.allow_introspection and node.name in ("__schema", "__type"):
                        introspection_hit = node.name

                    # Pagination check & multiplier
                    mult = 1
                    for arg_k in ("first", "last", "limit", "take"):
                        if arg_k in node.arguments:
                            val = resolve_arg_int(node.arguments[arg_k])
                            if val is not None:
                                if val < 0 or val > self.max_page_size:
                                    pagination_violation = f"Field '{node.name}' argument '{arg_k}={val}' exceeds max_page_size={self.max_page_size}"
                                mult = max(mult, min(max(val, 1), 1000))

                    base_w = self.field_weights.get(node.name, 1)
                    child_cost = walk_selections(node.selections, cur_depth, fpath, active_frags) if node.selections else 0
                    cost_sum += base_w + (mult * child_cost if child_cost else (base_w * (mult - 1)))

                elif isinstance(node, InlineFragmentNode):
                    directive_count += len(node.directives)
                    cost_sum += walk_selections(node.selections, depth, prefix, active_frags)

                elif isinstance(node, FragmentSpreadNode):
                    directive_count += len(node.directives)
                    if node.name in active_frags:
                        raise RecursionError(f"Circular fragment spread detected: '{node.name}'")
                    fdef = doc.fragments.get(node.name)
                    if fdef is None:
                        raise KeyError(f"Undefined fragment '{node.name}'")
                    directive_count += len(fdef.directives)
                    active_frags.add(node.name)
                    try:
                        cost_sum += walk_selections(fdef.selections, depth, prefix, active_frags)
                    finally:
                        active_frags.remove(node.name)
            return cost_sum

        try:
            for op in doc.operations:
                directive_count += len(op.directives)
                total_complexity += walk_selections(op.selections, 0, op.op_type, set())
        except RecursionError as exc:
            return QuerySecurityDecision(
                False, str(exc), "CIRCULAR_FRAGMENT", max_seen_depth, total_complexity,
                alias_count, directive_count, doc.token_count, tuple(o.op_type for o in doc.operations), tuple(field_paths), qhash,
            )
        except KeyError as exc:
            return QuerySecurityDecision(
                False, str(exc), "UNDEFINED_FRAGMENT", max_seen_depth, total_complexity,
                alias_count, directive_count, doc.token_count, tuple(o.op_type for o in doc.operations), tuple(field_paths), qhash,
            )

        op_types = tuple(o.op_type for o in doc.operations)
        fpaths_t = tuple(field_paths)

        if introspection_hit:
            return QuerySecurityDecision(False, f"Introspection field '{introspection_hit}' is blocked in production", "INTROSPECTION_BLOCKED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
        if pagination_violation:
            return QuerySecurityDecision(False, pagination_violation, "PAGINATION_CAP_EXCEEDED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
        if max_seen_depth > self.max_depth:
            return QuerySecurityDecision(False, f"Query depth {max_seen_depth} exceeds max_depth={self.max_depth}", "DEPTH_LIMIT_EXCEEDED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
        if alias_count > self.max_aliases:
            return QuerySecurityDecision(False, f"Alias count {alias_count} exceeds max_aliases={self.max_aliases}", "ALIAS_LIMIT_EXCEEDED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
        if directive_count > self.max_directives:
            return QuerySecurityDecision(False, f"Directive count {directive_count} exceeds max_directives={self.max_directives}", "DIRECTIVE_LIMIT_EXCEEDED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
        if total_complexity > self.max_complexity:
            return QuerySecurityDecision(False, f"Query complexity {total_complexity} exceeds max_complexity={self.max_complexity}", "COMPLEXITY_LIMIT_EXCEEDED", max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)

        return QuerySecurityDecision(True, "GraphQL query passed all static AST security gates", None, max_seen_depth, total_complexity, alias_count, directive_count, doc.token_count, op_types, fpaths_t, qhash)
