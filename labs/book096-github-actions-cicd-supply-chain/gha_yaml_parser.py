"""Zero-dependency indentation-sensitive YAML subset parser for GitHub Actions.

Designed specifically for offline static analysis of `.github/workflows/*.yml`
files using only the Python 3.11+ standard library. Preserves exact source line
numbers via `LineNode` wrappers and extracts inline suppression directives:

    # actionshield:ignore GHA-001 reason="Verified pinned mirror" expires=2027-12-31
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any


class YAMLParseError(ValueError):
    """Raised when a workflow YAML document contains unsupported or malformed syntax."""

    def __init__(self, message: str, line: int = 1, column: int = 1) -> None:
        super().__init__(f"Line {line}, column {column}: {message}")
        self.line = line
        self.column = column
        self.message = message


@dataclass
class LineNode:
    """AST wrapper storing a parsed YAML value alongside its source span."""

    value: Any
    line: int
    column: int = 1
    end_line: int | None = None
    content_start_line: int | None = None
    raw: str = ""

    def __post_init__(self) -> None:
        if self.end_line is None:
            self.end_line = self.line

    def unwrap(self) -> Any:
        """Recursively convert this LineNode tree into plain Python objects."""
        if isinstance(self.value, dict):
            return {
                k: (v.unwrap() if isinstance(v, LineNode) else v)
                for k, v in self.value.items()
            }
        if isinstance(self.value, list):
            return [
                item.unwrap() if isinstance(item, LineNode) else item
                for item in self.value
            ]
        return self.value

    def get_node(self, key: str) -> LineNode | None:
        """Return child LineNode for a mapping key, or None if absent/non-mapping."""
        if not isinstance(self.value, dict):
            return None
        child = self.value.get(key)
        return child if isinstance(child, LineNode) else None

    def get(self, key: str, default: Any = None) -> Any:
        """Return unwrapped value for a mapping key, or default."""
        node = self.get_node(key)
        return default if node is None else node.unwrap()

    def iter_mapping(self) -> list[tuple[str, LineNode]]:
        """Return key/LineNode pairs if this node wraps a mapping."""
        if not isinstance(self.value, dict):
            return []
        return [
            (str(k), v if isinstance(v, LineNode) else LineNode(v, self.line, self.column))
            for k, v in self.value.items()
        ]

    def iter_sequence(self) -> list[LineNode]:
        """Return child LineNodes if this node wraps a sequence."""
        if not isinstance(self.value, list):
            return []
        return [
            item if isinstance(item, LineNode) else LineNode(item, self.line, self.column)
            for item in self.value
        ]


@dataclass(frozen=True)
class SuppressionDirective:
    """Parsed inline suppression directive from a YAML comment."""

    rule_ids: tuple[str, ...]
    line: int
    reason: str = ""
    expires: str | None = None
    standalone: bool = False
    raw: str = ""

    def applies_to_line(self, target_line: int, target_end_line: int | None = None) -> bool:
        """Return True if this directive covers the target line or line span."""
        end = target_end_line if target_end_line is not None else target_line
        if self.standalone:
            return self.line == target_line - 1
        return target_line <= self.line <= end


@dataclass
class ParsedDocument:
    """Container returned by `parse_yaml`, holding AST root, raw lines, and suppressions."""

    root: LineNode
    lines: list[str]
    suppressions: list[SuppressionDirective] = field(default_factory=list)
    source: str = "<memory>"

    def unwrap(self) -> Any:
        """Return plain Python representation of the root document."""
        return self.root.unwrap()

    def get_line(self, line_number: int) -> str:
        """Return 1-indexed raw source line, or empty string if out of range."""
        if 1 <= line_number <= len(self.lines):
            return self.lines[line_number - 1]
        return ""


@dataclass(frozen=True)
class _RawLine:
    number: int
    indent: int
    text: str
    stripped: str


_SUPPRESSION_RE = re.compile(
    r"actionshield:ignore\s+(?P<rules>[A-Za-z0-9_,-]+)(?P<rest>.*)$",
    re.IGNORECASE,
)
_REASON_RE = re.compile(r'reason=(?:"([^"]*)"|\'([^\']*)\'|(\S+))')
_EXPIRES_RE = re.compile(r'expires=(?:"([^"]*)"|\'([^\']*)\'|(\S+))')
_BLOCK_HEADER_RE = re.compile(r"^([|>])([+-]?)([1-9]?)\s*$")
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _extract_comment(line: str) -> tuple[str, str]:
    """Split a line into (code_part, comment_part) respecting quoted strings."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip(), line[idx + 1 :].strip()
    return line.rstrip(), ""


def _parse_suppression(comment: str, line_no: int, standalone: bool) -> SuppressionDirective | None:
    """Parse an `# actionshield:ignore ...` comment into a SuppressionDirective."""
    match = _SUPPRESSION_RE.search(comment)
    if not match:
        return None
    raw_rules = match.group("rules")
    rule_ids = tuple(r.strip().upper() for r in raw_rules.split(",") if r.strip())
    if not rule_ids:
        return None
    rest = match.group("rest") or ""
    reason = ""
    reason_match = _REASON_RE.search(rest)
    if reason_match:
        reason = next((g for g in reason_match.groups() if g is not None), "").strip()
    expires: str | None = None
    expires_match = _EXPIRES_RE.search(rest)
    if expires_match:
        expires = next((g for g in expires_match.groups() if g is not None), "").strip()
    return SuppressionDirective(
        rule_ids=rule_ids,
        line=line_no,
        reason=reason,
        expires=expires,
        standalone=standalone,
        raw=comment,
    )


def _find_mapping_colon(text: str) -> int:
    """Locate the top-level YAML mapping key separator `:` outside quotes/brackets."""
    in_single = False
    in_double = False
    escaped = False
    bracket_depth = 0
    brace_depth = 0
    length = len(text)
    i = 0
    while i < length:
        ch = text[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < length and text[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == ":" and bracket_depth == 0 and brace_depth == 0:
                if i + 1 == length or text[i + 1].isspace():
                    return i
        i += 1
    return -1


def _unescape_double_quoted(raw: str) -> str:
    """Decode standard YAML double-quoted escape sequences."""
    out: list[str] = []
    i = 0
    n = len(raw)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "/": "/",
        "0": "\0",
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 5 < n:
                hex_part = raw[i + 2 : i + 6]
                try:
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
        out.append(ch)
        i += 1
    return "".join(out)


def _split_flow_items(inner: str) -> list[str]:
    """Split comma-separated flow collection elements respecting nesting and quotes."""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
                buf.append(ch)
            elif ch == "'":
                in_single = True
                buf.append(ch)
            elif ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf = []
            else:
                buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_key_token(raw_key: str) -> str:
    """Parse a mapping key as a string (preserving YAML 1.1 words like `on`)."""
    key = raw_key.strip()
    if len(key) >= 2 and key[0] == '"' and key[-1] == '"':
        return _unescape_double_quoted(key[1:-1])
    if len(key) >= 2 and key[0] == "'" and key[-1] == "'":
        return key[1:-1].replace("''", "'")
    return key


def _parse_scalar_or_flow(token: str, line: int, col: int) -> LineNode:
    """Parse an inline YAML scalar, flow sequence, or flow mapping into a LineNode."""
    s = token.strip()
    if not s:
        return LineNode(None, line, col, raw=token)

    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return LineNode(_unescape_double_quoted(s[1:-1]), line, col, raw=s)

    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return LineNode(s[1:-1].replace("''", "'"), line, col, raw=s)

    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return LineNode([], line, col, raw=s)
        items = [
            _parse_scalar_or_flow(part, line, col)
            for part in _split_flow_items(inner)
        ]
        return LineNode(items, line, col, raw=s)

    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return LineNode({}, line, col, raw=s)
        mapping: dict[str, LineNode] = {}
        for part in _split_flow_items(inner):
            colon = _find_mapping_colon(part)
            if colon == -1:
                raise YAMLParseError(f"Expected ':' in flow mapping entry {part!r}", line, col)
            k = _parse_key_token(part[:colon])
            v_str = part[colon + 1 :].strip()
            mapping[k] = _parse_scalar_or_flow(v_str, line, col)
        return LineNode(mapping, line, col, raw=s)

    lower = s.lower()
    if lower in ("null", "~"):
        return LineNode(None, line, col, raw=s)
    if lower == "true":
        return LineNode(True, line, col, raw=s)
    if lower == "false":
        return LineNode(False, line, col, raw=s)
    if _INT_RE.match(s):
        return LineNode(int(s), line, col, raw=s)
    if _FLOAT_RE.match(s):
        return LineNode(float(s), line, col, raw=s)

    return LineNode(s, line, col, raw=s)


class _YAMLParser:
    """Recursive-descent indentation-sensitive parser for GitHub Actions YAML."""

    def __init__(self, text: str, source: str = "<memory>") -> None:
        self.source = source
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        self.raw_lines: list[str] = normalized.split("\n")
        self.suppressions: list[SuppressionDirective] = []
        self.tokens: list[_RawLine] = []
        self.pos = 0
        self._tokenize()

    def _tokenize(self) -> None:
        for idx, raw_line in enumerate(self.raw_lines, start=1):
            stripped_all = raw_line.strip()
            if not stripped_all:
                continue
            if stripped_all in ("---", "..."):
                continue
            if stripped_all.startswith("#"):
                directive = _parse_suppression(stripped_all[1:].strip(), idx, standalone=True)
                if directive is not None:
                    self.suppressions.append(directive)
                continue

            leading_spaces = len(raw_line) - len(raw_line.lstrip(" "))
            if "\t" in raw_line[:leading_spaces] or (
                raw_line.startswith("\t") and not stripped_all.startswith("#")
            ):
                raise YAMLParseError("Tabs are not allowed for YAML indentation", idx, 1)

            code_part, comment_part = _extract_comment(raw_line)
            if comment_part:
                directive = _parse_suppression(comment_part, idx, standalone=False)
                if directive is not None:
                    self.suppressions.append(directive)

            stripped_code = code_part.strip()
            if not stripped_code:
                continue

            self.tokens.append(
                _RawLine(
                    number=idx,
                    indent=leading_spaces,
                    text=code_part,
                    stripped=stripped_code,
                )
            )

    def parse(self) -> ParsedDocument:
        if not self.tokens:
            return ParsedDocument(
                root=LineNode({}, 1, 1, end_line=max(1, len(self.raw_lines))),
                lines=self.raw_lines,
                suppressions=self.suppressions,
                source=self.source,
            )
        root = self._parse_block(self.tokens[0].indent)
        return ParsedDocument(
            root=root,
            lines=self.raw_lines,
            suppressions=self.suppressions,
            source=self.source,
        )

    def _peek(self) -> _RawLine | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _is_sequence_line(self, tok: _RawLine) -> bool:
        return tok.stripped == "-" or tok.stripped.startswith("- ")

    def _parse_block(self, expected_indent: int) -> LineNode:
        tok = self._peek()
        if tok is None:
            return LineNode(None, 1, 1)
        if self._is_sequence_line(tok):
            return self._parse_sequence(tok.indent)
        colon = _find_mapping_colon(tok.stripped)
        if colon != -1:
            return self._parse_mapping(tok.indent)
        self.pos += 1
        return _parse_scalar_or_flow(tok.stripped, tok.number, tok.indent + 1)

    def _parse_mapping(self, indent: int) -> LineNode:
        start_tok = self.tokens[self.pos]
        result: dict[str, LineNode] = {}
        end_line = start_tok.number

        while True:
            tok = self._peek()
            if tok is None or tok.indent < indent:
                break
            if tok.indent > indent:
                raise YAMLParseError(
                    f"Unexpected indentation ({tok.indent} > {indent}) inside mapping",
                    tok.number,
                    tok.indent + 1,
                )
            if self._is_sequence_line(tok):
                break

            colon = _find_mapping_colon(tok.stripped)
            if colon == -1:
                raise YAMLParseError(
                    f"Expected mapping key ':' in {tok.stripped!r}",
                    tok.number,
                    tok.indent + 1,
                )

            key = _parse_key_token(tok.stripped[:colon])
            val_part = tok.stripped[colon + 1 :].strip()
            self.pos += 1

            val_node = self._parse_mapping_value(val_part, tok)
            result[key] = val_node
            end_line = max(end_line, val_node.end_line or tok.number)

        return LineNode(result, start_tok.number, indent + 1, end_line=end_line)

    def _parse_mapping_value(self, val_part: str, key_tok: _RawLine) -> LineNode:
        if val_part:
            block_match = _BLOCK_HEADER_RE.match(val_part)
            if block_match:
                return self._parse_block_scalar(
                    style=block_match.group(1),
                    chomp=block_match.group(2),
                    indent_hint=block_match.group(3),
                    parent_indent=key_tok.indent,
                    header_line=key_tok.number,
                )
            return _parse_scalar_or_flow(val_part, key_tok.number, key_tok.indent + 1)

        nxt = self._peek()
        if nxt is None:
            return LineNode(None, key_tok.number, key_tok.indent + 1)

        if nxt.indent > key_tok.indent:
            return self._parse_block(nxt.indent)

        if nxt.indent == key_tok.indent and self._is_sequence_line(nxt):
            return self._parse_sequence(nxt.indent)

        return LineNode(None, key_tok.number, key_tok.indent + 1)

    def _parse_sequence(self, indent: int) -> LineNode:
        start_tok = self.tokens[self.pos]
        items: list[LineNode] = []
        end_line = start_tok.number

        while True:
            tok = self._peek()
            if tok is None or tok.indent < indent:
                break
            if tok.indent > indent:
                raise YAMLParseError(
                    f"Unexpected indentation ({tok.indent} > {indent}) inside sequence",
                    tok.number,
                    tok.indent + 1,
                )
            if not self._is_sequence_line(tok):
                break

            self.pos += 1
            after_dash = tok.stripped[1:].lstrip(" ")
            item_indent = tok.indent + 2

            if not after_dash:
                nxt = self._peek()
                if nxt is not None and nxt.indent > tok.indent:
                    item_node = self._parse_block(nxt.indent)
                else:
                    item_node = LineNode(None, tok.number, tok.indent + 1)
                items.append(item_node)
                end_line = max(end_line, item_node.end_line or tok.number)
                continue

            block_match = _BLOCK_HEADER_RE.match(after_dash)
            if block_match:
                item_node = self._parse_block_scalar(
                    style=block_match.group(1),
                    chomp=block_match.group(2),
                    indent_hint=block_match.group(3),
                    parent_indent=tok.indent,
                    header_line=tok.number,
                )
                items.append(item_node)
                end_line = max(end_line, item_node.end_line or tok.number)
                continue

            colon = _find_mapping_colon(after_dash)
            if colon != -1 and not (after_dash.startswith("{") and after_dash.endswith("}")):
                item_node = self._parse_inline_sequence_mapping(tok, after_dash, colon, item_indent)
                items.append(item_node)
                end_line = max(end_line, item_node.end_line or tok.number)
                continue

            item_node = _parse_scalar_or_flow(after_dash, tok.number, item_indent + 1)
            items.append(item_node)
            end_line = max(end_line, item_node.end_line or tok.number)

        return LineNode(items, start_tok.number, indent + 1, end_line=end_line)

    def _parse_inline_sequence_mapping(
        self,
        dash_tok: _RawLine,
        after_dash: str,
        colon: int,
        item_indent: int,
    ) -> LineNode:
        """Parse `- key: val` followed by sibling mapping keys indented under `key`."""
        first_key = _parse_key_token(after_dash[:colon])
        first_val_part = after_dash[colon + 1 :].strip()
        synthetic_tok = _RawLine(
            number=dash_tok.number,
            indent=item_indent,
            text=dash_tok.text,
            stripped=after_dash,
        )
        mapping: dict[str, LineNode] = {}
        first_val = self._parse_mapping_value(first_val_part, synthetic_tok)
        mapping[first_key] = first_val
        end_line = max(dash_tok.number, first_val.end_line or dash_tok.number)

        while True:
            nxt = self._peek()
            if nxt is None or nxt.indent < item_indent:
                break
            if nxt.indent > item_indent:
                raise YAMLParseError(
                    f"Unexpected indentation ({nxt.indent} > {item_indent}) in sequence mapping",
                    nxt.number,
                    nxt.indent + 1,
                )
            if self._is_sequence_line(nxt):
                break
            nxt_colon = _find_mapping_colon(nxt.stripped)
            if nxt_colon == -1:
                raise YAMLParseError(
                    f"Expected mapping key ':' in {nxt.stripped!r}",
                    nxt.number,
                    nxt.indent + 1,
                )
            k = _parse_key_token(nxt.stripped[:nxt_colon])
            v_part = nxt.stripped[nxt_colon + 1 :].strip()
            self.pos += 1
            v_node = self._parse_mapping_value(v_part, nxt)
            mapping[k] = v_node
            end_line = max(end_line, v_node.end_line or nxt.number)

        return LineNode(mapping, dash_tok.number, dash_tok.indent + 1, end_line=end_line)

    def _parse_block_scalar(
        self,
        style: str,
        chomp: str,
        indent_hint: str,
        parent_indent: int,
        header_line: int,
    ) -> LineNode:
        """Parse `|`, `|-`, `|+`, `>`, `>-`, `>+` block scalars directly from raw lines."""
        raw_idx = header_line  # 0-based index of the line immediately after header_line
        collected: list[tuple[int, str]] = []
        block_indent: int | None = parent_indent + int(indent_hint) if indent_hint else None

        while raw_idx < len(self.raw_lines):
            raw_line = self.raw_lines[raw_idx]
            line_no = raw_idx + 1
            if not raw_line.strip():
                collected.append((line_no, ""))
                raw_idx += 1
                continue
            leading = len(raw_line) - len(raw_line.lstrip(" "))
            if leading <= parent_indent:
                break
            if block_indent is None:
                block_indent = leading
            if leading < block_indent:
                break
            collected.append((line_no, raw_line[block_indent:]))
            raw_idx += 1

        # Advance self.pos past any tokenized lines consumed inside the block scalar.
        last_consumed_line = header_line
        for ln, _ in collected:
            if ln > last_consumed_line:
                last_consumed_line = ln
        while self.pos < len(self.tokens) and self.tokens[self.pos].number <= last_consumed_line:
            self.pos += 1

        # Remove trailing empty lines unless '+' chomping keeps them.
        trailing_empties = 0
        while collected and collected[-1][1] == "":
            collected.pop()
            trailing_empties += 1

        content_start_line = collected[0][0] if collected else header_line
        end_line = collected[-1][0] if collected else header_line
        text_lines = [content for _, content in collected]

        if style == "|":
            body = "\n".join(text_lines)
        else:
            # Folded scalar `>`: join adjacent non-empty non-indented lines with spaces.
            folded_parts: list[str] = []
            for idx, ln_text in enumerate(text_lines):
                if idx == 0:
                    folded_parts.append(ln_text)
                    continue
                prev = text_lines[idx - 1]
                if ln_text == "" or prev == "" or ln_text.startswith(" ") or prev.startswith(" "):
                    folded_parts.append("\n" + ln_text)
                else:
                    folded_parts.append(" " + ln_text)
            body = "".join(folded_parts)

        if text_lines:
            if chomp == "-":
                pass
            elif chomp == "+":
                body += "\n" * (1 + trailing_empties)
            else:
                body += "\n"
        elif chomp == "+" and trailing_empties > 0:
            body = "\n" * trailing_empties

        return LineNode(
            value=body,
            line=header_line,
            column=parent_indent + 1,
            end_line=end_line,
            content_start_line=content_start_line,
            raw=body,
        )


def parse_yaml(text: str, source: str = "<memory>") -> ParsedDocument:
    """Parse a GitHub Actions YAML string into a `ParsedDocument`."""
    return _YAMLParser(text, source=source).parse()


def parse_yaml_file(path: str | Path) -> ParsedDocument:
    """Read and parse a GitHub Actions YAML file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    return parse_yaml(content, source=str(file_path))


def unwrap_node(node: LineNode) -> Any:
    """Convenience helper to convert a `LineNode` into plain Python data."""
    return node.unwrap()
