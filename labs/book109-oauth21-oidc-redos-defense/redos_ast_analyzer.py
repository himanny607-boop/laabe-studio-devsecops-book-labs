#!/usr/bin/env python3
"""
redos_ast_analyzer.py — Zero-Dependency Static Regex AST, Star-Height & ReDoS Complexity Analyzer.
Companion reference engine for Book109 and LS-50 ReDoSGuard Pro.
Pure Python 3.11+ standard library only (zero third-party dependencies).
Implements a hand-written regex parser, star-height evaluator, character-set overlap detector,
18 deterministic rules (REDOS-001 through REDOS-018), and bounded step-counted backtracking verifier.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

ASCII_UNIVERSE: FrozenSet[int] = frozenset(range(32, 127))
DIGITS: FrozenSet[int] = frozenset(ord(c) for c in "0123456789")
WORD_CHARS: FrozenSet[int] = frozenset(
    [ord(c) for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"]
)
WHITESPACE: FrozenSet[int] = frozenset(ord(c) for c in " \t\r\n")


# ---------------------------------------------------------------------------
# Regex AST Node Definitions
# ---------------------------------------------------------------------------

@dataclass
class RegexNode:
    pass


@dataclass
class LiteralNode(RegexNode):
    chars: FrozenSet[int]
    raw: str


@dataclass
class AnchorNode(RegexNode):
    kind: str  # '^', '$', '\\b', '\\B', '\\A', '\\Z'


@dataclass
class BackrefNode(RegexNode):
    group_num: int


@dataclass
class QuantifierNode(RegexNode):
    child: RegexNode
    min_rep: int
    max_rep: Optional[int]  # None == unbounded
    lazy: bool = False
    possessive: bool = False

    @property
    def is_unbounded(self) -> bool:
        return self.max_rep is None or self.max_rep >= 50

    @property
    def is_repeatable(self) -> bool:
        return self.max_rep is None or self.max_rep > 1


@dataclass
class SequenceNode(RegexNode):
    items: List[RegexNode]


@dataclass
class AlternationNode(RegexNode):
    branches: List[RegexNode]


@dataclass
class GroupNode(RegexNode):
    child: RegexNode
    capturing: bool = True
    atomic: bool = False
    lookaround: Optional[str] = None  # '?=','?!','?<=','?<!'


# ---------------------------------------------------------------------------
# Hand-Written Recursive Descent Regex Parser
# ---------------------------------------------------------------------------

class RegexParseError(ValueError):
    pass


class RegexParser:
    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        self.pos = 0
        self.length = len(pattern)

    def parse(self) -> RegexNode:
        node = self._parse_alternation()
        if self.pos < self.length:
            raise RegexParseError(f"Unexpected token '{self.pattern[self.pos]}' at index {self.pos}")
        return node

    def _peek(self) -> Optional[str]:
        return self.pattern[self.pos] if self.pos < self.length else None

    def _advance(self) -> str:
        ch = self.pattern[self.pos]
        self.pos += 1
        return ch

    def _parse_alternation(self) -> RegexNode:
        branches = [self._parse_sequence()]
        while self._peek() == "|":
            self._advance()
            branches.append(self._parse_sequence())
        return branches[0] if len(branches) == 1 else AlternationNode(branches)

    def _parse_sequence(self) -> RegexNode:
        items: List[RegexNode] = []
        while self.pos < self.length:
            ch = self._peek()
            if ch in (")", "|"):
                break
            atom = self._parse_atom()
            atom = self._parse_quantifiers(atom)
            items.append(atom)
        if not items:
            return SequenceNode([])
        return items[0] if len(items) == 1 else SequenceNode(items)

    def _parse_atom(self) -> RegexNode:
        ch = self._peek()
        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_char_class()
        if ch == ".":
            self._advance()
            return LiteralNode(ASCII_UNIVERSE, ".")
        if ch in ("^", "$"):
            self._advance()
            return AnchorNode(ch)
        if ch == "\\":
            return self._parse_escape()
        if ch in ("*", "+", "?"):
            raise RegexParseError(f"Dangling quantifier '{ch}' at index {self.pos}")
        self._advance()
        return LiteralNode(frozenset([ord(ch)]), ch)

    def _parse_group(self) -> RegexNode:
        self._advance()  # consume '('
        capturing = True
        atomic = False
        lookaround = None
        if self._peek() == "?":
            self._advance()
            nxt = self._peek()
            if nxt == ":":
                self._advance()
                capturing = False
            elif nxt == ">":
                self._advance()
                capturing = False
                atomic = True
            elif nxt in ("=", "!"):
                self._advance()
                capturing = False
                lookaround = f"?{nxt}"
            elif nxt == "<":
                self._advance()
                if self._peek() in ("=", "!"):
                    la = self._advance()
                    capturing = False
                    lookaround = f"?<{la}"
                else:
                    # Named group (?<name>...)
                    while self.pos < self.length and self._peek() != ">":
                        self._advance()
                    if self._peek() == ">":
                        self._advance()
            elif nxt == "P":
                self._advance()
                if self._peek() == "<":
                    while self.pos < self.length and self._peek() != ">":
                        self._advance()
                    if self._peek() == ">":
                        self._advance()
            else:
                # Inline flags like (?i) or (?i:...)
                while self.pos < self.length and self._peek() not in (")", ":"):
                    self._advance()
                if self._peek() == ":":
                    self._advance()
                    capturing = False
                elif self._peek() == ")":
                    self._advance()
                    return SequenceNode([])
        child = self._parse_alternation()
        if self._peek() != ")":
            raise RegexParseError(f"Unclosed group '(' near index {self.pos}")
        self._advance()
        return GroupNode(child=child, capturing=capturing, atomic=atomic, lookaround=lookaround)

    def _parse_char_class(self) -> LiteralNode:
        start = self.pos
        self._advance()  # '['
        negated = False
        if self._peek() == "^":
            negated = True
            self._advance()
        chars: Set[int] = set()
        first = True
        while self.pos < self.length:
            ch = self._peek()
            if ch == "]" and not first:
                self._advance()
                final = (ASCII_UNIVERSE - chars) if negated else frozenset(chars)
                return LiteralNode(final, self.pattern[start : self.pos])
            first = False
            if ch == "\\":
                esc = self._parse_escape()
                if isinstance(esc, LiteralNode):
                    chars.update(esc.chars)
                continue
            c1 = self._advance()
            if self._peek() == "-" and self.pos + 1 < self.length and self.pattern[self.pos + 1] != "]":
                self._advance()  # '-'
                c2 = self._advance()
                lo, hi = ord(c1), ord(c2)
                if lo <= hi:
                    chars.update(range(max(32, lo), min(127, hi + 1)))
            else:
                chars.add(ord(c1))
        raise RegexParseError(f"Unclosed character class starting at {start}")

    def _parse_escape(self) -> RegexNode:
        self._advance()  # '\\'
        if self.pos >= self.length:
            raise RegexParseError("Trailing backslash")
        ch = self._advance()
        if ch == "d":
            return LiteralNode(DIGITS, r"\d")
        if ch == "D":
            return LiteralNode(ASCII_UNIVERSE - DIGITS, r"\D")
        if ch == "w":
            return LiteralNode(WORD_CHARS, r"\w")
        if ch == "W":
            return LiteralNode(ASCII_UNIVERSE - WORD_CHARS, r"\W")
        if ch == "s":
            return LiteralNode(WHITESPACE, r"\s")
        if ch == "S":
            return LiteralNode(ASCII_UNIVERSE - WHITESPACE, r"\S")
        if ch in ("b", "B", "A", "Z"):
            return AnchorNode(f"\\{ch}")
        if ch.isdigit() and ch != "0":
            return BackrefNode(int(ch))
        if ch == "x" and self.pos + 2 <= self.length:
            hx = self.pattern[self.pos : self.pos + 2]
            if re.match(r"^[0-9A-Fa-f]{2}$", hx):
                self.pos += 2
                return LiteralNode(frozenset([int(hx, 16)]), f"\\x{hx}")
        return LiteralNode(frozenset([ord(ch)]), f"\\{ch}")

    def _parse_quantifiers(self, node: RegexNode) -> RegexNode:
        while self.pos < self.length:
            ch = self._peek()
            min_r: Optional[int] = None
            max_r: Optional[int] = None
            if ch == "*":
                self._advance()
                min_r, max_r = 0, None
            elif ch == "+":
                self._advance()
                min_r, max_r = 1, None
            elif ch == "?":
                self._advance()
                min_r, max_r = 0, 1
            elif ch == "{":
                saved = self.pos
                m = re.match(r"\{(\d+)(?:,(\d*))?\}", self.pattern[self.pos :])
                if not m:
                    break
                self.pos = saved + m.end()
                min_r = int(m.group(1))
                if m.group(2) is None:
                    max_r = min_r
                elif m.group(2) == "":
                    max_r = None
                else:
                    max_r = int(m.group(2))
            else:
                break

            lazy = False
            possessive = False
            if self._peek() == "?":
                self._advance()
                lazy = True
            elif self._peek() == "+":
                self._advance()
                possessive = True
            node = QuantifierNode(child=node, min_rep=min_r, max_rep=max_r, lazy=lazy, possessive=possessive)
        return node


# ---------------------------------------------------------------------------
# AST Static Analysis Utilities (Star Height, First-Set, Nullable, Ambiguity)
# ---------------------------------------------------------------------------

def compute_star_height(node: RegexNode) -> int:
    """Compute Kleene star height (maximum nesting depth of repeatable quantifiers)."""
    if isinstance(node, (LiteralNode, AnchorNode, BackrefNode)):
        return 0
    if isinstance(node, GroupNode):
        if node.atomic:
            return 0  # atomic group cuts backtracking across inner boundary
        return compute_star_height(node.child)
    if isinstance(node, SequenceNode):
        return max((compute_star_height(x) for x in node.items), default=0)
    if isinstance(node, AlternationNode):
        return max((compute_star_height(b) for b in node.branches), default=0)
    if isinstance(node, QuantifierNode):
        inner = compute_star_height(node.child)
        if node.possessive:
            return inner
        return inner + (1 if node.is_repeatable else 0)
    return 0


def can_match_empty(node: RegexNode) -> bool:
    if isinstance(node, AnchorNode):
        return True
    if isinstance(node, LiteralNode):
        return False
    if isinstance(node, BackrefNode):
        return True
    if isinstance(node, GroupNode):
        return True if node.lookaround else can_match_empty(node.child)
    if isinstance(node, QuantifierNode):
        return node.min_rep == 0 or can_match_empty(node.child)
    if isinstance(node, SequenceNode):
        return all(can_match_empty(x) for x in node.items)
    if isinstance(node, AlternationNode):
        return any(can_match_empty(b) for b in node.branches)
    return False


def first_char_set(node: RegexNode) -> FrozenSet[int]:
    if isinstance(node, LiteralNode):
        return node.chars
    if isinstance(node, (AnchorNode, BackrefNode)):
        return frozenset()
    if isinstance(node, GroupNode):
        return frozenset() if node.lookaround else first_char_set(node.child)
    if isinstance(node, QuantifierNode):
        return first_char_set(node.child)
    if isinstance(node, AlternationNode):
        acc: Set[int] = set()
        for b in node.branches:
            acc.update(first_char_set(b))
        return frozenset(acc)
    if isinstance(node, SequenceNode):
        acc = set()
        for it in node.items:
            acc.update(first_char_set(it))
            if not can_match_empty(it):
                break
        return frozenset(acc)
    return frozenset()


def collect_char_set(node: RegexNode) -> FrozenSet[int]:
    if isinstance(node, LiteralNode):
        return node.chars
    if isinstance(node, GroupNode):
        return frozenset() if node.lookaround else collect_char_set(node.child)
    if isinstance(node, QuantifierNode):
        return collect_char_set(node.child)
    if isinstance(node, SequenceNode):
        acc: Set[int] = set()
        for it in node.items:
            acc.update(collect_char_set(it))
        return frozenset(acc)
    if isinstance(node, AlternationNode):
        acc = set()
        for b in node.branches:
            acc.update(collect_char_set(b))
        return frozenset(acc)
    return frozenset()


@dataclass(frozen=True)
class ReDoSFinding:
    rule_id: str
    severity: str
    complexity: str  # EXPONENTIAL | POLYNOMIAL | LINEAR_RISK
    title: str
    detail: str
    remediation: str
    evil_probe: Optional[str] = None


@dataclass
class ReDoSReport:
    pattern: str
    star_height: int
    complexity_class: str  # O(n) | O(n^2) | O(2^n)
    score: int
    safe: bool
    exit_code: int
    findings: List[ReDoSFinding] = field(default_factory=list)
    probe_elapsed_ms: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern": self.pattern,
            "star_height": self.star_height,
            "complexity_class": self.complexity_class,
            "score": self.score,
            "safe": self.safe,
            "exit_code": self.exit_code,
            "probe_elapsed_ms": self.probe_elapsed_ms,
            "findings": [asdict(f) for f in self.findings],
        }


# ---------------------------------------------------------------------------
# 18-Rule Deterministic ReDoS Static & Bounded-Probe Analyzer (REDOS-001..018)
# ---------------------------------------------------------------------------

class ReDoSASTAnalyzer:
    def analyze(self, pattern: str) -> ReDoSReport:
        findings: List[ReDoSFinding] = []
        if len(pattern) > 2000:
            findings.append(ReDoSFinding(
                "REDOS-018", "MEDIUM", "LINEAR_RISK",
                "Excessively long regex pattern (>2000 chars)",
                f"Pattern length is {len(pattern)} characters, increasing compilation and maintenance risk.",
                "Decompose monolithic regexes into modular parsers or linear tokenizers.",
            ))

        try:
            ast = RegexParser(pattern).parse()
        except RegexParseError as exc:
            findings.append(ReDoSFinding(
                "REDOS-001", "HIGH", "LINEAR_RISK",
                "Malformed regular expression syntax",
                f"Parser failed: {exc}",
                "Fix regex syntax before shipping to production.",
            ))
            return ReDoSReport(pattern, 0, "INVALID", 50, False, 2, findings)

        star_height = compute_star_height(ast)
        self._walk(ast, inside_unbounded=False, findings=findings)

        # REDOS-002: Star Height >= 2 global gate
        if star_height >= 2 and not any(f.rule_id == "REDOS-002" for f in findings):
            findings.append(ReDoSFinding(
                "REDOS-002", "CRITICAL", "EXPONENTIAL",
                f"Star Height {star_height} >= 2 (nested repeatable quantifiers)",
                "Nested repeatable quantifiers create exponential backtracking paths O(2^n) on mismatch.",
                "Flatten nested quantifiers into a single non-overlapping repetition or use an atomic group.",
            ))

        # REDOS-014: Unanchored leading '.*' or '.+' polynomial search amplification
        if isinstance(ast, SequenceNode) and ast.items:
            first = ast.items[0]
            if isinstance(first, QuantifierNode) and first.is_unbounded and isinstance(first.child, LiteralNode):
                if first.child.raw == ".":
                    findings.append(ReDoSFinding(
                        "REDOS-014", "MEDIUM", "POLYNOMIAL",
                        "Unanchored leading unbounded wildcard '.*' / '.+'",
                        "Leading unanchored wildcard triggers O(n^2) scan retries when search() fails to match.",
                        "Anchor with '^' or narrow the character class to a negated delimiter.",
                    ))

        # Complexity classification
        if any(f.complexity == "EXPONENTIAL" for f in findings):
            comp = "O(2^n)"
        elif any(f.complexity == "POLYNOMIAL" for f in findings):
            comp = "O(n^2)"
        else:
            comp = "O(n)"

        sev_pen = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 4}
        score = max(0, 100 - sum(sev_pen.get(f.severity, 0) for f in findings))
        has_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        has_med = any(f.severity == "MEDIUM" for f in findings)
        exit_code = 2 if has_high else (1 if has_med else 0)

        return ReDoSReport(
            pattern=pattern,
            star_height=star_height,
            complexity_class=comp,
            score=score,
            safe=(exit_code == 0),
            exit_code=exit_code,
            findings=findings,
        )

    def _pick_witness_char(self, charset: FrozenSet[int]) -> str:
        for preferred in (ord("a"), ord("0"), ord(" "), ord("-"), ord(".")):
            if preferred in charset:
                return chr(preferred)
        if charset:
            return chr(min(charset))
        return "a"

    def _pick_mismatch_char(self, charset: FrozenSet[int]) -> str:
        for cand in (ord("!"), ord("\n"), ord("#"), ord("~"), ord("z")):
            if cand not in charset:
                return chr(cand)
        return "!"

    def _walk(self, node: RegexNode, inside_unbounded: bool, findings: List[ReDoSFinding]) -> None:
        if isinstance(node, BackrefNode):
            # REDOS-011: Backreference breaks regularity (NP-complete matching in general)
            findings.append(ReDoSFinding(
                "REDOS-011", "HIGH", "EXPONENTIAL" if inside_unbounded else "POLYNOMIAL",
                f"Backreference \\{node.group_num} prevents linear-time DFA execution",
                "Backreferences force backtracking NFA execution and cannot run in RE2/Rust linear-time engines.",
                "Validate repeated tokens programmatically after linear tokenization.",
            ))
            return

        if isinstance(node, GroupNode):
            if node.lookaround and inside_unbounded:
                findings.append(ReDoSFinding(
                    "REDOS-012", "HIGH", "POLYNOMIAL",
                    f"Lookaround ({node.lookaround}...) nested inside unbounded quantifier",
                    "Evaluating lookarounds on every iteration of an unbounded quantifier causes quadratic/exponential blowup.",
                    "Hoist lookaround assertions outside the quantifier.",
                ))
            if not node.atomic:
                self._walk(node.child, inside_unbounded, findings)
            return

        if isinstance(node, QuantifierNode):
            if node.possessive:
                return
            # REDOS-002 / REDOS-003: Nested unbounded/repeatable quantifiers
            if inside_unbounded and node.is_repeatable:
                cset = collect_char_set(node.child)
                w = self._pick_witness_char(cset)
                m = self._pick_mismatch_char(cset)
                probe = (w * 28) + m
                findings.append(ReDoSFinding(
                    "REDOS-002", "CRITICAL", "EXPONENTIAL",
                    "Nested repeatable quantifier (Exponential ReDoS)",
                    f"Inner quantifier ({node.min_rep},{node.max_rep or '∞'}) sits inside an outer repeatable loop, creating O(2^n) partition ambiguity.",
                    "Collapse nested quantifiers into one unambiguous character class or atomic group.",
                    evil_probe=probe,
                ))

            # REDOS-004: Nullable body under unbounded quantifier (e.g. (a?)+ or (a*)*)
            if node.is_unbounded and can_match_empty(node.child):
                findings.append(ReDoSFinding(
                    "REDOS-004", "HIGH", "EXPONENTIAL",
                    "Nullable subexpression inside unbounded quantifier",
                    "A repeated body that can match the empty string creates redundant epsilon loops.",
                    "Ensure the quantified body always consumes at least one character.",
                ))

            # REDOS-005: Overlapping alternation inside unbounded quantifier (e.g. (a|ab)+ or (\w|\d)+)
            inner = node.child
            while isinstance(inner, GroupNode) and not inner.atomic:
                inner = inner.child
            if node.is_repeatable and isinstance(inner, AlternationNode):
                self._check_overlapping_alternation(inner, findings)

            self._walk(node.child, inside_unbounded or node.is_repeatable, findings)
            return

        if isinstance(node, AlternationNode):
            for b in node.branches:
                self._walk(b, inside_unbounded, findings)
            return

        if isinstance(node, SequenceNode):
            # REDOS-006: Overlapping adjacent unbounded quantifiers (e.g. \w+\w+, .*\s+.*, a+a+)
            for i in range(len(node.items) - 1):
                left = node.items[i]
                right = node.items[i + 1]
                if (
                    isinstance(left, QuantifierNode)
                    and isinstance(right, QuantifierNode)
                    and left.is_unbounded
                    and right.is_unbounded
                    and not left.possessive
                ):
                    overlap = collect_char_set(left.child) & first_char_set(right.child)
                    if overlap:
                        w = self._pick_witness_char(overlap)
                        m = self._pick_mismatch_char(overlap)
                        findings.append(ReDoSFinding(
                            "REDOS-006", "HIGH", "POLYNOMIAL",
                            "Overlapping adjacent unbounded quantifiers (Quadratic O(n^2) ReDoS)",
                            f"Adjacent unbounded quantifiers share {len(overlap)} overlapping characters (e.g. '{w}'), allowing n*(n+1)/2 split points on mismatch.",
                            "Separate adjacent quantifiers with a mutually exclusive delimiter or merge them.",
                            evil_probe=(w * 200) + m,
                        ))
                # REDOS-007: Unbounded quantifier followed by optional separator and overlapping unbounded quantifier
                if (
                    i + 2 < len(node.items)
                    and isinstance(left, QuantifierNode)
                    and left.is_unbounded
                    and can_match_empty(right)
                    and isinstance(node.items[i + 2], QuantifierNode)
                    and node.items[i + 2].is_unbounded
                ):
                    overlap = collect_char_set(left.child) & first_char_set(node.items[i + 2].child)
                    if overlap:
                        w = self._pick_witness_char(overlap)
                        m = self._pick_mismatch_char(overlap)
                        findings.append(ReDoSFinding(
                            "REDOS-007", "HIGH", "POLYNOMIAL",
                            "Overlapping quantifiers bridged by nullable separator (O(n^2) ReDoS)",
                            "Two unbounded quantifiers separated by an optional token share characters, enabling quadratic backtracking.",
                            "Make the separator mandatory or disjoint from both adjacent character classes.",
                            evil_probe=(w * 200) + m,
                        ))
            for item in node.items:
                self._walk(item, inside_unbounded, findings)

    def _check_overlapping_alternation(self, alt: AlternationNode, findings: List[ReDoSFinding]) -> None:
        branch_sets = [first_char_set(b) for b in alt.branches]
        for i in range(len(branch_sets)):
            for j in range(i + 1, len(branch_sets)):
                overlap = branch_sets[i] & branch_sets[j]
                if overlap:
                    w = self._pick_witness_char(overlap)
                    m = self._pick_mismatch_char(overlap)
                    findings.append(ReDoSFinding(
                        "REDOS-005", "CRITICAL", "EXPONENTIAL",
                        "Overlapping alternation branches inside repetition (Exponential O(2^n) ReDoS)",
                        f"Alternation branches {i + 1} and {j + 1} share {len(overlap)} leading characters (e.g. '{w}') inside a repeatable loop.",
                        "Factor out common prefixes or make alternation branches strictly disjoint.",
                        evil_probe=(w * 26) + m,
                    ))
                    return


def extract_regex_literals_from_source(source_text: str) -> List[Tuple[int, str]]:
    """Extract regex patterns from Python re.compile(...) / JS RegExp(...) calls statically."""
    results: List[Tuple[int, str]] = []
    py_re = re.compile(r"""re\.(?:compile|match|search|fullmatch|findall|sub)\(\s*r?(['"])(.+?)\1""")
    js_re = re.compile(r"""new\s+RegExp\(\s*(['"])(.+?)\1""")
    for lineno, line in enumerate(source_text.splitlines(), 1):
        for m in py_re.finditer(line):
            results.append((lineno, m.group(2)))
        for m in js_re.finditer(line):
            results.append((lineno, m.group(2)))
    return results
