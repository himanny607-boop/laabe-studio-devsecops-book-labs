#!/usr/bin/env python3
"""Zero-Dependency Kubernetes YAML Security Auditor (Python 3.11+ Stdlib Only).

Provides:
1. A robust zero-dependency multi-document YAML parser supporting `---`/`...`
   document separators, nested mappings and sequences, comments, block scalars
   (`|`, `|-`, `|+`, `>`, `>-`, `>+`), flow collections (`{...}`, `[...]`),
   and YAML anchors/aliases/merge keys (`&anchor`, `*alias`, `<<`).
2. Static Pod Security Standards (Baseline & Restricted) and Supply-Chain
   auditing across 22 deterministic rules (K8S-001 through K8S-022).
3. Deterministic security scoring (0-100), JSON reports, OASIS SARIF 2.1.0
   reports, and strict CI/CD exit-code gating.

No external packages required. Pure Python 3.11+ standard library.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

# =============================================================================
# Section 1: Zero-Dependency Multi-Document YAML Parser
# =============================================================================


class YAMLParseError(ValueError):
    """Raised when a YAML document contains invalid syntax."""

    def __init__(self, message: str, line: int = 0, source: str = "<string>") -> None:
        self.line = line
        self.source = source
        super().__init__(f"{source}:{line}: {message}" if line else f"{source}: {message}")


@dataclasses.dataclass(slots=True)
class ParsedDocument:
    """Represents a single parsed YAML document with source metadata."""

    data: Any
    source: str
    doc_index: int
    start_line: int


class _Line:
    """Internal preprocessed line preserving original line number and indentation."""

    __slots__ = ("lineno", "raw", "indent", "text")

    def __init__(self, lineno: int, raw: str, indent: int, text: str) -> None:
        self.lineno = lineno
        self.raw = raw
        self.indent = indent
        self.text = text


def _strip_comment(line: str) -> str:
    """Strip YAML comments (`# ...`) outside single or double quotes."""
    in_single = False
    in_double = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < length and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if ch == '"' and not _is_escaped(line, i):
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in (" ", "\t"):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _is_escaped(text: str, pos: int) -> bool:
    """Return True if character at `pos` is preceded by an odd number of backslashes."""
    backslashes = 0
    idx = pos - 1
    while idx >= 0 and text[idx] == "\\":
        backslashes += 1
        idx -= 1
    return (backslashes % 2) == 1


def _find_unquoted_colon(text: str) -> int:
    """Find the index of a YAML mapping key-value `:` outside quotes and flow brackets."""
    in_single = False
    in_double = False
    brace_depth = 0
    bracket_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single and not _is_escaped(text, i):
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == ":" and brace_depth == 0 and bracket_depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    return i
        i += 1
    return -1


def _split_flow_items(inner: str, source: str, lineno: int) -> list[str]:
    """Split comma-separated items inside a YAML flow sequence or mapping."""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    brace_depth = 0
    bracket_depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "'" and not in_double:
            buf.append(ch)
            if in_single and i + 1 < n and inner[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single and not _is_escaped(inner, i):
            buf.append(ch)
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "{":
                brace_depth += 1
                buf.append(ch)
            elif ch == "}":
                brace_depth -= 1
                if brace_depth < 0:
                    raise YAMLParseError("Unmatched closing brace '}'", lineno, source)
                buf.append(ch)
            elif ch == "[":
                bracket_depth += 1
                buf.append(ch)
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    raise YAMLParseError("Unmatched closing bracket ']'", lineno, source)
                buf.append(ch)
            elif ch == "," and brace_depth == 0 and bracket_depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1

    if in_single or in_double:
        raise YAMLParseError("Unterminated quoted string in flow collection", lineno, source)
    if brace_depth != 0 or bracket_depth != 0:
        raise YAMLParseError("Unclosed flow collection delimiter", lineno, source)

    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


class ZeroDepYAMLParser:
    """Zero-dependency multi-document YAML 1.2 subset parser for Kubernetes manifests."""

    _INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9_]*)$")
    _HEX_RE = re.compile(r"^0x[0-9a-fA-F_]+$")
    _OCT_RE = re.compile(r"^0o[0-7_]+$")
    _FLOAT_RE = re.compile(
        r"^[+-]?(?:(?:[0-9][0-9_]*\.[0-9_]*|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9]+)?|[0-9][0-9_]*[eE][+-]?[0-9]+)$"
    )
    _ANCHOR_RE = re.compile(r"^&([A-Za-z0-9_.-]+)(?:\s+(.*))?$")
    _ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_.-]+)$")
    _BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?)([1-9]?)$")

    def __init__(self, source: str = "<string>") -> None:
        self.source = source
        self.anchors: dict[str, Any] = {}

    def parse_all(self, content: str) -> list[ParsedDocument]:
        """Parse all YAML documents in `content` separated by `---`."""
        raw_lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        doc_chunks: list[tuple[int, list[tuple[int, str]]]] = []
        current_lines: list[tuple[int, str]] = []
        current_start = 1
        in_block_scalar = False
        block_parent_indent = -1

        for lineno, raw in enumerate(raw_lines, start=1):
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip(" "))

            if in_block_scalar:
                if stripped == "" or indent > block_parent_indent:
                    current_lines.append((lineno, raw))
                    continue
                in_block_scalar = False
                block_parent_indent = -1

            if raw.startswith("---") and (len(raw) == 3 or raw[3] in (" ", "\t", "#")):
                if current_lines:
                    doc_chunks.append((current_start, current_lines))
                    current_lines = []
                current_start = lineno + 1
                continue

            if raw.startswith("...") and (len(raw) == 3 or raw[3] in (" ", "\t", "#")):
                if current_lines:
                    doc_chunks.append((current_start, current_lines))
                    current_lines = []
                current_start = lineno + 1
                continue

            if stripped.startswith("%YAML") or stripped.startswith("%TAG"):
                continue

            no_comment = _strip_comment(raw)
            after_colon_val = ""
            colon_idx = _find_unquoted_colon(no_comment.lstrip(" "))
            if colon_idx != -1:
                after_colon_val = no_comment.lstrip(" ")[colon_idx + 1 :].strip()
            elif no_comment.lstrip(" ").startswith("- "):
                after_colon_val = no_comment.lstrip(" ")[2:].strip()
            if self._BLOCK_SCALAR_RE.match(after_colon_val):
                in_block_scalar = True
                block_parent_indent = indent

            current_lines.append((lineno, raw))

        if current_lines:
            doc_chunks.append((current_start, current_lines))

        documents: list[ParsedDocument] = []
        for idx, (start_line, chunk) in enumerate(doc_chunks):
            self.anchors = {}
            lines = self._tokenize_lines(chunk)
            if not lines:
                continue
            first_meaningful_line = lines[0].lineno
            value, next_pos = self._parse_node(lines, 0, lines[0].indent)
            if next_pos < len(lines):
                # Allow trailing comments/blank lines already stripped; unexpected content is an error.
                raise YAMLParseError(
                    f"Unexpected trailing content: {lines[next_pos].text!r}",
                    lines[next_pos].lineno,
                    self.source,
                )
            if value is not None:
                documents.append(
                    ParsedDocument(
                        data=value,
                        source=self.source,
                        doc_index=idx,
                        start_line=max(start_line, first_meaningful_line),
                    )
                )
        return documents

    def _tokenize_lines(self, chunk: list[tuple[int, str]]) -> list[_Line]:
        """Convert raw lines into `_Line` tokens while preserving block scalar internals."""
        result: list[_Line] = []
        i = 0
        n = len(chunk)
        while i < n:
            lineno, raw = chunk[i]
            if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
                raise YAMLParseError("Tab indentation is not allowed in YAML", lineno, self.source)
            cleaned = _strip_comment(raw)
            if not cleaned.strip():
                i += 1
                continue
            indent = len(cleaned) - len(cleaned.lstrip(" "))
            text = cleaned[indent:]
            result.append(_Line(lineno=lineno, raw=raw, indent=indent, text=text))

            # Check whether this line starts a block scalar so subsequent raw lines stay verbatim
            tail = ""
            if text.startswith("- "):
                tail = text[2:].strip()
                cidx = _find_unquoted_colon(tail)
                if cidx != -1:
                    tail = tail[cidx + 1 :].strip()
            else:
                cidx = _find_unquoted_colon(text)
                if cidx != -1:
                    tail = text[cidx + 1 :].strip()

            # Strip optional leading anchor on block scalar indicator
            anchor_match = self._ANCHOR_RE.match(tail)
            if anchor_match and anchor_match.group(2):
                tail = anchor_match.group(2).strip()

            if self._BLOCK_SCALAR_RE.match(tail):
                i += 1
                while i < n:
                    b_lineno, b_raw = chunk[i]
                    b_stripped = b_raw.strip()
                    b_indent = len(b_raw) - len(b_raw.lstrip(" "))
                    if b_stripped == "" or b_indent > indent:
                        result.append(
                            _Line(
                                lineno=b_lineno,
                                raw=b_raw,
                                indent=b_indent if b_stripped else indent + 1,
                                text=b_raw,
                            )
                        )
                        i += 1
                    else:
                        break
                continue
            i += 1
        return result

    def _parse_node(self, lines: list[_Line], pos: int, expected_indent: int) -> tuple[Any, int]:
        if pos >= len(lines):
            return None, pos
        line = lines[pos]
        if line.text == "-" or line.text.startswith("- "):
            return self._parse_sequence(lines, pos, line.indent)
        if _find_unquoted_colon(line.text) != -1:
            return self._parse_mapping(lines, pos, line.indent)
        return self._parse_inline_value(line.text, line.lineno), pos + 1

    def _parse_sequence(self, lines: list[_Line], pos: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        n = len(lines)
        while pos < n:
            line = lines[pos]
            if line.indent < seq_indent:
                break
            if line.indent > seq_indent:
                raise YAMLParseError(
                    f"Unexpected indentation {line.indent} inside sequence at indent {seq_indent}",
                    line.lineno,
                    self.source,
                )
            if not (line.text == "-" or line.text.startswith("- ")):
                break

            rest = line.text[1:].lstrip(" ")
            item_indent = line.indent + 2
            pos += 1

            if not rest:
                if pos < n and lines[pos].indent > seq_indent:
                    val, pos = self._parse_node(lines, pos, lines[pos].indent)
                    items.append(val)
                else:
                    items.append(None)
                continue

            # Check for block scalar directly after `- `
            anchor_name: str | None = None
            am = self._ANCHOR_RE.match(rest)
            if am:
                anchor_name = am.group(1)
                rest = (am.group(2) or "").strip()
                if not rest:
                    if pos < n and lines[pos].indent > seq_indent:
                        val, pos = self._parse_node(lines, pos, lines[pos].indent)
                    else:
                        val = None
                    self.anchors[anchor_name] = copy.deepcopy(val)
                    items.append(val)
                    continue

            if self._BLOCK_SCALAR_RE.match(rest):
                val, pos = self._parse_block_scalar(lines, pos, seq_indent, rest, line.lineno)
                if anchor_name:
                    self.anchors[anchor_name] = val
                items.append(val)
                continue

            # Nested inline sequence `- - a`
            if rest == "-" or rest.startswith("- "):
                synthetic = _Line(line.lineno, line.raw, item_indent, rest)
                sub_lines = [synthetic]
                while pos < n and lines[pos].indent >= item_indent:
                    sub_lines.append(lines[pos])
                    pos += 1
                val, _ = self._parse_sequence(sub_lines, 0, item_indent)
                if anchor_name:
                    self.anchors[anchor_name] = copy.deepcopy(val)
                items.append(val)
                continue

            # Mapping item inline after `- ` (e.g., `- name: app`)
            colon_idx = _find_unquoted_colon(rest)
            if colon_idx != -1:
                synthetic = _Line(line.lineno, line.raw, item_indent, rest)
                sub_lines = [synthetic]
                while pos < n and lines[pos].indent >= item_indent:
                    sub_lines.append(lines[pos])
                    pos += 1
                val, _ = self._parse_mapping(sub_lines, 0, item_indent)
                if anchor_name:
                    self.anchors[anchor_name] = copy.deepcopy(val)
                items.append(val)
                continue

            # Flow collection spanning potentially multiple lines
            if rest.startswith("{") or rest.startswith("["):
                combined, pos = self._collect_multiline_flow(rest, lines, pos, line.lineno)
                val = self._parse_inline_value(combined, line.lineno)
                if anchor_name:
                    self.anchors[anchor_name] = copy.deepcopy(val)
                items.append(val)
                continue

            val = self._parse_inline_value(rest, line.lineno)
            if anchor_name:
                self.anchors[anchor_name] = copy.deepcopy(val)
            items.append(val)
        return items, pos

    def _parse_mapping(self, lines: list[_Line], pos: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        n = len(lines)
        while pos < n:
            line = lines[pos]
            if line.indent < map_indent:
                break
            if line.indent > map_indent:
                raise YAMLParseError(
                    f"Unexpected indentation {line.indent} inside mapping at indent {map_indent}",
                    line.lineno,
                    self.source,
                )
            if line.text == "-" or line.text.startswith("- "):
                break

            colon_idx = _find_unquoted_colon(line.text)
            if colon_idx == -1:
                raise YAMLParseError(
                    f"Expected mapping key: value pair, got {line.text!r}",
                    line.lineno,
                    self.source,
                )

            raw_key = line.text[:colon_idx].strip()
            raw_val = line.text[colon_idx + 1 :].strip()
            key = self._parse_key(raw_key, line.lineno)
            pos += 1

            anchor_name: str | None = None
            am = self._ANCHOR_RE.match(raw_val)
            if am:
                anchor_name = am.group(1)
                raw_val = (am.group(2) or "").strip()

            if not raw_val:
                if pos < n and (
                    lines[pos].indent > map_indent
                    or (
                        lines[pos].indent == map_indent
                        and (lines[pos].text == "-" or lines[pos].text.startswith("- "))
                    )
                ):
                    val, pos = self._parse_node(lines, pos, lines[pos].indent)
                else:
                    val = None
            elif self._BLOCK_SCALAR_RE.match(raw_val):
                val, pos = self._parse_block_scalar(lines, pos, map_indent, raw_val, line.lineno)
            elif raw_val.startswith("{") or raw_val.startswith("["):
                combined, pos = self._collect_multiline_flow(raw_val, lines, pos, line.lineno)
                val = self._parse_inline_value(combined, line.lineno)
            else:
                val = self._parse_inline_value(raw_val, line.lineno)

            if anchor_name:
                self.anchors[anchor_name] = copy.deepcopy(val)

            if key == "<<":
                self._apply_merge_key(mapping, val, line.lineno)
            else:
                mapping[key] = val

        return mapping, pos

    def _apply_merge_key(self, target: dict[str, Any], merge_val: Any, lineno: int) -> None:
        if isinstance(merge_val, dict):
            for k, v in merge_val.items():
                if k not in target:
                    target[k] = copy.deepcopy(v)
        elif isinstance(merge_val, list):
            for entry in merge_val:
                if not isinstance(entry, dict):
                    raise YAMLParseError("YAML merge key '<<' list items must be mappings", lineno, self.source)
                for k, v in entry.items():
                    if k not in target:
                        target[k] = copy.deepcopy(v)
        else:
            raise YAMLParseError("YAML merge key '<<' requires a mapping or list of mappings", lineno, self.source)

    def _collect_multiline_flow(
        self, first: str, lines: list[_Line], pos: int, start_lineno: int
    ) -> tuple[str, int]:
        """Accumulate lines until flow brackets/braces balance."""
        parts = [first]
        while not self._is_flow_balanced(" ".join(parts)):
            if pos >= len(lines):
                raise YAMLParseError("Unclosed flow collection", start_lineno, self.source)
            parts.append(lines[pos].text.strip())
            pos += 1
        return " ".join(parts), pos

    @staticmethod
    def _is_flow_balanced(text: str) -> bool:
        in_single = False
        in_double = False
        braces = 0
        brackets = 0
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "'" and not in_double:
                if in_single and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = not in_single
            elif ch == '"' and not in_single and not _is_escaped(text, i):
                in_double = not in_double
            elif not in_single and not in_double:
                if ch == "{":
                    braces += 1
                elif ch == "}":
                    braces -= 1
                elif ch == "[":
                    brackets += 1
                elif ch == "]":
                    brackets -= 1
            i += 1
        return not in_single and not in_double and braces == 0 and brackets == 0

    def _parse_block_scalar(
        self,
        lines: list[_Line],
        pos: int,
        parent_indent: int,
        header: str,
        lineno: int,
    ) -> tuple[str, int]:
        m = self._BLOCK_SCALAR_RE.match(header)
        if not m:
            raise YAMLParseError(f"Invalid block scalar header {header!r}", lineno, self.source)
        style, chomp, explicit_indent_str = m.group(1), m.group(2), m.group(3)
        block_lines: list[str] = []
        content_indent: int | None = (
            parent_indent + int(explicit_indent_str) if explicit_indent_str else None
        )

        while pos < len(lines):
            ln = lines[pos]
            raw = ln.raw
            stripped = raw.strip()
            if stripped == "":
                block_lines.append("")
                pos += 1
                continue
            cur_indent = len(raw) - len(raw.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if content_indent is None:
                content_indent = cur_indent
            block_lines.append(raw[min(content_indent, len(raw)) :])
            pos += 1

        # Count trailing empty lines for chomping
        trailing_empty = 0
        while block_lines and block_lines[-1] == "":
            block_lines.pop()
            trailing_empty += 1

        if style == "|":
            body = "\n".join(block_lines)
        else:
            # Folded scalar `>`: single newlines between non-empty non-indented lines fold to spaces
            folded: list[str] = []
            for idx, b_line in enumerate(block_lines):
                if idx == 0:
                    folded.append(b_line)
                elif b_line == "" or block_lines[idx - 1] == "" or b_line.startswith(" "):
                    folded.append("\n" + b_line)
                else:
                    folded.append(" " + b_line)
            body = "".join(folded)

        if not block_lines:
            return ("\n" * trailing_empty) if chomp == "+" else "", pos
        if chomp == "-":
            return body, pos
        if chomp == "+":
            return body + "\n" + ("\n" * trailing_empty), pos
        return body + "\n", pos

    def _parse_key(self, raw_key: str, lineno: int) -> str:
        val = self._parse_inline_value(raw_key, lineno)
        if val is None:
            return "null"
        return str(val)

    def _parse_inline_value(self, token: str, lineno: int) -> Any:
        token = token.strip()
        if not token:
            return None

        # Alias resolution
        alias_m = self._ALIAS_RE.match(token)
        if alias_m:
            name = alias_m.group(1)
            if name not in self.anchors:
                raise YAMLParseError(f"Undefined YAML alias '*{name}'", lineno, self.source)
            return copy.deepcopy(self.anchors[name])

        # Inline anchor prefix
        anchor_m = self._ANCHOR_RE.match(token)
        if anchor_m:
            name = anchor_m.group(1)
            remainder = (anchor_m.group(2) or "").strip()
            val = self._parse_inline_value(remainder, lineno)
            self.anchors[name] = copy.deepcopy(val)
            return val

        # Double-quoted string
        if token.startswith('"'):
            if len(token) < 2 or not token.endswith('"') or _is_escaped(token, len(token) - 1):
                raise YAMLParseError(f"Unterminated double-quoted string: {token!r}", lineno, self.source)
            return self._unescape_double_quoted(token[1:-1])

        # Single-quoted string
        if token.startswith("'"):
            if len(token) < 2 or not token.endswith("'"):
                raise YAMLParseError(f"Unterminated single-quoted string: {token!r}", lineno, self.source)
            return token[1:-1].replace("''", "'")

        # Flow sequence
        if token.startswith("["):
            if not token.endswith("]"):
                raise YAMLParseError(f"Unclosed flow sequence: {token!r}", lineno, self.source)
            inner = token[1:-1].strip()
            if not inner:
                return []
            return [self._parse_inline_value(part, lineno) for part in _split_flow_items(inner, self.source, lineno)]

        # Flow mapping
        if token.startswith("{"):
            if not token.endswith("}"):
                raise YAMLParseError(f"Unclosed flow mapping: {token!r}", lineno, self.source)
            inner = token[1:-1].strip()
            if not inner:
                return {}
            result: dict[str, Any] = {}
            for entry in _split_flow_items(inner, self.source, lineno):
                cidx = _find_unquoted_colon(entry)
                if cidx == -1:
                    raise YAMLParseError(f"Invalid flow mapping entry: {entry!r}", lineno, self.source)
                k = self._parse_key(entry[:cidx].strip(), lineno)
                v = self._parse_inline_value(entry[cidx + 1 :].strip(), lineno)
                if k == "<<":
                    self._apply_merge_key(result, v, lineno)
                else:
                    result[k] = v
            return result

        # Nulls
        lower = token.lower()
        if lower in ("null", "~"):
            return None

        # Booleans (YAML 1.2 core + Kubernetes common true/false)
        if lower == "true":
            return True
        if lower == "false":
            return False

        # Integers
        if self._INT_RE.match(token):
            return int(token.replace("_", ""))
        if self._HEX_RE.match(token):
            return int(token.replace("_", ""), 16)
        if self._OCT_RE.match(token):
            return int(token.replace("_", ""), 8)

        # Floats
        if self._FLOAT_RE.match(token):
            return float(token.replace("_", ""))

        return token

    @staticmethod
    def _unescape_double_quoted(text: str) -> str:
        escapes = {
            "n": "\n",
            "r": "\r",
            "t": "\t",
            '"': '"',
            "\\": "\\",
            "/": "/",
            "0": "\0",
        }
        out: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if nxt == "u" and i + 5 < n:
                    hex_str = text[i + 2 : i + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hex_str):
                        out.append(chr(int(hex_str, 16)))
                        i += 6
                        continue
            out.append(ch)
            i += 1
        return "".join(out)


def parse_yaml_documents(content: str, source: str = "<string>") -> list[ParsedDocument]:
    """Convenience helper to parse all YAML documents from a string."""
    return ZeroDepYAMLParser(source=source).parse_all(content)


# =============================================================================
# Section 2: Security Rule Catalog & Findings Model
# =============================================================================

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0}
SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


@dataclasses.dataclass(frozen=True, slots=True)
class RuleDefinition:
    rule_id: str
    title: str
    severity: str
    pss_profile: str  # "baseline", "restricted", or "hardening"
    category: str
    description: str
    remediation: str


RULE_CATALOG: dict[str, RuleDefinition] = {
    "K8S-001": RuleDefinition(
        rule_id="K8S-001",
        title="Privileged container enabled",
        severity="CRITICAL",
        pss_profile="baseline",
        category="Privilege Escalation",
        description="Container runs with securityContext.privileged=true, granting nearly all host root capabilities.",
        remediation="Set securityContext.privileged: false or remove it entirely.",
    ),
    "K8S-002": RuleDefinition(
        rule_id="K8S-002",
        title="Host namespace sharing enabled",
        severity="CRITICAL",
        pss_profile="baseline",
        category="Host Isolation",
        description="Pod shares hostNetwork, hostPID, or hostIPC, breaking container namespace isolation.",
        remediation="Set hostNetwork, hostPID, and hostIPC to false (or omit them).",
    ),
    "K8S-003": RuleDefinition(
        rule_id="K8S-003",
        title="HostPort binding configured",
        severity="HIGH",
        pss_profile="baseline",
        category="Host Isolation",
        description="Container binds directly to a host network port via ports[].hostPort.",
        remediation="Remove hostPort and expose the workload via a Kubernetes Service or Ingress.",
    ),
    "K8S-004": RuleDefinition(
        rule_id="K8S-004",
        title="Unsafe Linux capabilities added",
        severity="CRITICAL",
        pss_profile="baseline",
        category="Linux Capabilities",
        description="Container adds Linux capabilities outside the Pod Security Standards allowlist.",
        remediation="Drop ALL capabilities and add only NET_BIND_SERVICE if strictly required.",
    ),
    "K8S-005": RuleDefinition(
        rule_id="K8S-005",
        title="Privilege escalation not explicitly disabled",
        severity="HIGH",
        pss_profile="restricted",
        category="Privilege Escalation",
        description="securityContext.allowPrivilegeEscalation is not explicitly set to false.",
        remediation="Set securityContext.allowPrivilegeEscalation: false on every container.",
    ),
    "K8S-006": RuleDefinition(
        rule_id="K8S-006",
        title="Container may run as root user",
        severity="HIGH",
        pss_profile="restricted",
        category="User Identity",
        description="Workload does not enforce runAsNonRoot: true or explicitly sets runAsUser: 0.",
        remediation="Set runAsNonRoot: true and a non-zero runAsUser (e.g., 10001) at pod or container level.",
    ),
    "K8S-007": RuleDefinition(
        rule_id="K8S-007",
        title="Root filesystem is writable",
        severity="MEDIUM",
        pss_profile="restricted",
        category="Filesystem Hardening",
        description="securityContext.readOnlyRootFilesystem is not set to true, allowing runtime binary tampering.",
        remediation="Set readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths like /tmp.",
    ),
    "K8S-008": RuleDefinition(
        rule_id="K8S-008",
        title="Capabilities do not drop ALL",
        severity="HIGH",
        pss_profile="restricted",
        category="Linux Capabilities",
        description="Restricted PSS requires every container to drop ALL Linux capabilities.",
        remediation="Add securityContext.capabilities.drop: ['ALL'] to every container.",
    ),
    "K8S-009": RuleDefinition(
        rule_id="K8S-009",
        title="Seccomp profile missing or unconfined",
        severity="HIGH",
        pss_profile="restricted",
        category="Kernel Hardening",
        description="Pod/container lacks seccompProfile.type of RuntimeDefault or Localhost.",
        remediation="Set securityContext.seccompProfile.type: RuntimeDefault at the pod or container level.",
    ),
    "K8S-010": RuleDefinition(
        rule_id="K8S-010",
        title="Mutable or untagged container image",
        severity="HIGH",
        pss_profile="hardening",
        category="Supply Chain",
        description="Image uses ':latest' or omits an explicit version tag, making builds non-deterministic.",
        remediation="Pin the image to an explicit semantic version tag and immutable @sha256 digest.",
    ),
    "K8S-011": RuleDefinition(
        rule_id="K8S-011",
        title="Container image not pinned to SHA-256 digest",
        severity="MEDIUM",
        pss_profile="hardening",
        category="Supply Chain",
        description="Image reference lacks an immutable '@sha256:<64-hex>' digest pin.",
        remediation="Pin image references by digest (e.g., registry.example.com/app@sha256:...).",
    ),
    "K8S-012": RuleDefinition(
        rule_id="K8S-012",
        title="Missing CPU or memory resource limits",
        severity="MEDIUM",
        pss_profile="hardening",
        category="Resource Governance",
        description="Container omits resources.limits.cpu or resources.limits.memory, risking node exhaustion.",
        remediation="Define explicit resources.requests and resources.limits for both cpu and memory.",
    ),
    "K8S-013": RuleDefinition(
        rule_id="K8S-013",
        title="HostPath volume mounted",
        severity="HIGH",
        pss_profile="baseline",
        category="Host Isolation",
        description="Pod mounts a hostPath volume, exposing host filesystem files to the container.",
        remediation="Replace hostPath with PersistentVolumeClaim, emptyDir, ConfigMap, or projected volumes.",
    ),
    "K8S-014": RuleDefinition(
        rule_id="K8S-014",
        title="Container runtime socket mounted via hostPath",
        severity="CRITICAL",
        pss_profile="baseline",
        category="Host Isolation",
        description="Pod mounts a container runtime socket (Docker/containerd/CRI-O), enabling immediate host takeover.",
        remediation="Remove the runtime socket hostPath mount immediately.",
    ),
    "K8S-015": RuleDefinition(
        rule_id="K8S-015",
        title="ServiceAccount token auto-mounted",
        severity="MEDIUM",
        pss_profile="hardening",
        category="Identity & Credentials",
        description="automountServiceAccountToken is not explicitly set to false, exposing API tokens on disk.",
        remediation="Set spec.automountServiceAccountToken: false unless the pod must call the Kubernetes API.",
    ),
    "K8S-016": RuleDefinition(
        rule_id="K8S-016",
        title="Workload uses default ServiceAccount",
        severity="MEDIUM",
        pss_profile="hardening",
        category="Identity & Credentials",
        description="Pod uses the namespace 'default' ServiceAccount instead of a dedicated least-privilege identity.",
        remediation="Create a dedicated ServiceAccount per workload and assign spec.serviceAccountName.",
    ),
    "K8S-017": RuleDefinition(
        rule_id="K8S-017",
        title="Unsafe procMount or elevated init/ephemeral container",
        severity="CRITICAL",
        pss_profile="baseline",
        category="Container Isolation",
        description="Container sets procMount=Unmasked or an initContainer/ephemeralContainer runs with elevated privileges.",
        remediation="Keep procMount as Default and apply identical Restricted securityContext to init/ephemeral containers.",
    ),
    "K8S-018": RuleDefinition(
        rule_id="K8S-018",
        title="Unsafe AppArmor or SELinux security profile",
        severity="HIGH",
        pss_profile="baseline",
        category="Kernel Hardening",
        description="Pod or container disables AppArmor (Unconfined) or configures privileged SELinux labels.",
        remediation="Use RuntimeDefault or Localhost AppArmor profile and approved SELinux types (container_t).",
    ),
    "K8S-019": RuleDefinition(
        rule_id="K8S-019",
        title="Disallowed volume type under Restricted PSS",
        severity="MEDIUM",
        pss_profile="restricted",
        category="Storage Hardening",
        description="Pod uses a volume type outside the Restricted PSS allowlist.",
        remediation="Use only configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, or secret volumes.",
    ),
    "K8S-020": RuleDefinition(
        rule_id="K8S-020",
        title="Hardcoded secret in container environment variable",
        severity="HIGH",
        pss_profile="hardening",
        category="Secrets Hygiene",
        description="Container env[] defines a literal value for a sensitive key name (password, token, secret, api_key).",
        remediation="Inject secrets via CSI Secrets Store Driver or mounted Secret volumes instead of literal env values.",
    ),
    "K8S-021": RuleDefinition(
        rule_id="K8S-021",
        title="Unsafe sysctl configured",
        severity="HIGH",
        pss_profile="baseline",
        category="Kernel Hardening",
        description="Pod configures a sysctl outside Kubernetes safe namespaced sysctls.",
        remediation="Remove unsafe sysctls and restrict to Kubernetes-approved safe sysctls only.",
    ),
    "K8S-022": RuleDefinition(
        rule_id="K8S-022",
        title="Shared process namespace or untrusted image registry",
        severity="MEDIUM",
        pss_profile="hardening",
        category="Supply Chain & Isolation",
        description="Pod enables shareProcessNamespace: true or pulls an image from an unapproved registry.",
        remediation="Disable shareProcessNamespace unless required for sidecar signaling, and pull only from approved registries.",
    ),
}

# Constants per Kubernetes Pod Security Standards v1.30+
BASELINE_ALLOWED_CAPS = frozenset(
    {
        "AUDIT_WRITE",
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "FSETID",
        "KILL",
        "MKNOD",
        "NET_BIND_SERVICE",
        "SETFCAP",
        "SETGID",
        "SETPCAP",
        "SETUID",
        "SYS_CHROOT",
    }
)
RESTRICTED_ALLOWED_CAPS = frozenset({"NET_BIND_SERVICE"})
RESTRICTED_ALLOWED_VOLUMES = frozenset(
    {
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    }
)
SAFE_SYSCTLS = frozenset(
    {
        "kernel.shm_rmid_forced",
        "net.ipv4.ip_local_port_range",
        "net.ipv4.ip_unprivileged_port_start",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.ping_group_range",
        "net.ipv4.ip_local_reserved_ports",
        "net.ipv4.tcp_keepalive_time",
        "net.ipv4.tcp_fin_timeout",
        "net.ipv4.tcp_keepalive_intvl",
        "net.ipv4.tcp_keepalive_probes",
    }
)
ALLOWED_SELINUX_TYPES = frozenset({"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
RUNTIME_SOCKET_MARKERS = (
    "docker.sock",
    "containerd.sock",
    "crio.sock",
    "cri-dockerd.sock",
    "dockershim.sock",
)
SENSITIVE_ENV_RE = re.compile(
    r"(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|AUTH_KEY|DB_PASS)",
    re.IGNORECASE,
)
SHA256_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")

WORKLOAD_KINDS = frozenset(
    {
        "Pod",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
        "Job",
        "CronJob",
        "ReplicationController",
    }
)


@dataclasses.dataclass(slots=True)
class AuditFinding:
    rule_id: str
    severity: str
    pss_profile: str
    resource_kind: str
    resource_name: str
    namespace: str
    container: str
    source: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(slots=True)
class AuditReport:
    profile: str
    files_scanned: int
    documents_parsed: int
    workloads_audited: int
    score: int
    findings: list[AuditFinding]
    parse_errors: list[dict[str, Any]]

    def severity_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "kube_yaml_security_auditor",
            "version": __version__,
            "profile": self.profile,
            "summary": {
                "files_scanned": self.files_scanned,
                "documents_parsed": self.documents_parsed,
                "workloads_audited": self.workloads_audited,
                "total_findings": len(self.findings),
                "score": self.score,
                "severity_counts": self.severity_counts(),
                "parse_error_count": len(self.parse_errors),
            },
            "findings": [f.to_dict() for f in self.findings],
            "parse_errors": self.parse_errors,
        }

    def to_sarif(self) -> dict[str, Any]:
        """Generate an OASIS SARIF 2.1.0 compliant code-scanning report."""
        triggered_ids = sorted({f.rule_id for f in self.findings})
        rules_meta: list[dict[str, Any]] = []
        for rid in triggered_ids:
            rd = RULE_CATALOG.get(rid)
            if rd is None:
                continue
            rules_meta.append(
                {
                    "id": rd.rule_id,
                    "name": rd.title.replace(" ", ""),
                    "shortDescription": {"text": rd.title},
                    "fullDescription": {"text": rd.description},
                    "help": {"text": rd.remediation},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(rd.severity, "warning")},
                    "properties": {
                        "severity": rd.severity,
                        "pssProfile": rd.pss_profile,
                        "category": rd.category,
                        "tags": ["kubernetes", "security", rd.pss_profile],
                    },
                }
            )

        results: list[dict[str, Any]] = []
        for f in self.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {
                        "text": (
                            f"[{f.resource_kind}/{f.namespace}/{f.resource_name}"
                            f"{':' + f.container if f.container else ''}] {f.message}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.source},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity,
                        "pssProfile": f.pss_profile,
                        "remediation": f.remediation,
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "kube-yaml-security-auditor",
                            "version": __version__,
                            "informationUri": "https://laabe-studio.pages.dev/tools/",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


# =============================================================================
# Section 3: Kubernetes Pod Security Standards Auditor Engine
# =============================================================================


class KubeYAMLSecurityAuditor:
    """Static security auditor for Kubernetes YAML manifests."""

    def __init__(
        self,
        profile: str = "restricted",
        ignore_rules: set[str] | None = None,
        allow_registries: tuple[str, ...] = (),
    ) -> None:
        if profile not in ("baseline", "restricted"):
            raise ValueError(f"Unsupported profile {profile!r}; expected 'baseline' or 'restricted'")
        self.profile = profile
        self.ignore_rules = {r.upper() for r in (ignore_rules or set())}
        self.allow_registries = tuple(r.rstrip("/") for r in allow_registries if r.strip())

    def audit_text(self, yaml_text: str, source: str = "<string>") -> AuditReport:
        findings: list[AuditFinding] = []
        parse_errors: list[dict[str, Any]] = []
        workloads_audited = 0
        docs: list[ParsedDocument] = []

        try:
            docs = parse_yaml_documents(yaml_text, source=source)
        except YAMLParseError as exc:
            parse_errors.append({"source": source, "line": exc.line, "error": str(exc)})
            return AuditReport(
                profile=self.profile,
                files_scanned=1,
                documents_parsed=0,
                workloads_audited=0,
                score=0,
                findings=[],
                parse_errors=parse_errors,
            )

        for doc in docs:
            audited, doc_findings = self._audit_document(doc)
            if audited:
                workloads_audited += 1
            findings.extend(doc_findings)

        score = self._compute_score(findings)
        return AuditReport(
            profile=self.profile,
            files_scanned=1,
            documents_parsed=len(docs),
            workloads_audited=workloads_audited,
            score=score,
            findings=findings,
            parse_errors=parse_errors,
        )

    def audit_paths(self, paths: list[str | Path]) -> AuditReport:
        yaml_files = self._collect_yaml_files(paths)
        all_findings: list[AuditFinding] = []
        all_errors: list[dict[str, Any]] = []
        total_docs = 0
        total_workloads = 0

        for file_path in yaml_files:
            try:
                content = file_path.read_text(encoding="utf-8")
            except OSError as exc:
                all_errors.append({"source": str(file_path), "line": 0, "error": str(exc)})
                continue
            sub_report = self.audit_text(content, source=str(file_path))
            total_docs += sub_report.documents_parsed
            total_workloads += sub_report.workloads_audited
            all_findings.extend(sub_report.findings)
            all_errors.extend(sub_report.parse_errors)

        score = 0 if (all_errors and total_docs == 0) else self._compute_score(all_findings)
        return AuditReport(
            profile=self.profile,
            files_scanned=len(yaml_files),
            documents_parsed=total_docs,
            workloads_audited=total_workloads,
            score=score,
            findings=all_findings,
            parse_errors=all_errors,
        )

    @staticmethod
    def _collect_yaml_files(paths: list[str | Path]) -> list[Path]:
        collected: list[Path] = []
        for p in paths:
            path = Path(p)
            if path.is_file():
                collected.append(path)
            elif path.is_dir():
                for root, dirs, files in os.walk(path):
                    dirs.sort()
                    for fname in sorted(files):
                        if fname.endswith((".yaml", ".yml")):
                            collected.append(Path(root) / fname)
        return collected

    def _rule_enabled(self, rule_id: str) -> bool:
        if rule_id in self.ignore_rules:
            return False
        rd = RULE_CATALOG[rule_id]
        if self.profile == "baseline" and rd.pss_profile == "restricted":
            return False
        return True

    def _emit(
        self,
        findings: list[AuditFinding],
        rule_id: str,
        kind: str,
        name: str,
        namespace: str,
        container: str,
        source: str,
        line: int,
        message: str,
    ) -> None:
        if not self._rule_enabled(rule_id):
            return
        rd = RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=rd.severity,
                pss_profile=rd.pss_profile,
                resource_kind=kind,
                resource_name=name,
                namespace=namespace,
                container=container,
                source=source,
                line=line,
                message=message,
                remediation=rd.remediation,
            )
        )

    def _audit_document(self, doc: ParsedDocument) -> tuple[bool, list[AuditFinding]]:
        data = doc.data
        if not isinstance(data, dict):
            return False, []

        # Handle Kubernetes List wrapper (kind: List)
        if data.get("kind") == "List" and isinstance(data.get("items"), list):
            any_audited = False
            combined: list[AuditFinding] = []
            for item in data["items"]:
                if isinstance(item, dict):
                    sub_doc = ParsedDocument(item, doc.source, doc.doc_index, doc.start_line)
                    a, f = self._audit_document(sub_doc)
                    any_audited = any_audited or a
                    combined.extend(f)
            return any_audited, combined

        kind = str(data.get("kind") or "")
        if kind not in WORKLOAD_KINDS:
            return False, []

        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        name = str(metadata.get("name") or "<unnamed>")
        namespace = str(metadata.get("namespace") or "default")
        pod_spec, pod_annotations = self._extract_pod_spec(kind, data, metadata)
        if not isinstance(pod_spec, dict):
            return False, []

        findings: list[AuditFinding] = []
        self._check_pod_level(findings, kind, name, namespace, pod_spec, pod_annotations, doc)

        pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
        container_groups: list[tuple[str, Any]] = [
            ("containers", pod_spec.get("containers")),
            ("initContainers", pod_spec.get("initContainers")),
            ("ephemeralContainers", pod_spec.get("ephemeralContainers")),
        ]
        for group_name, group_val in container_groups:
            if not isinstance(group_val, list):
                continue
            for idx, container in enumerate(group_val):
                if not isinstance(container, dict):
                    continue
                cname = str(container.get("name") or f"{group_name}[{idx}]")
                self._check_container_level(
                    findings=findings,
                    kind=kind,
                    name=name,
                    namespace=namespace,
                    container=container,
                    container_name=cname,
                    container_group=group_name,
                    pod_sc=pod_sc,
                    pod_annotations=pod_annotations,
                    doc=doc,
                )

        return True, findings

    @staticmethod
    def _extract_pod_spec(
        kind: str, data: dict[str, Any], top_meta: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        spec = data.get("spec")
        if not isinstance(spec, dict):
            return None, {}
        top_ann = top_meta.get("annotations") if isinstance(top_meta.get("annotations"), dict) else {}
        if kind == "Pod":
            return spec, top_ann
        if kind == "CronJob":
            job_tpl = spec.get("jobTemplate")
            if not isinstance(job_tpl, dict):
                return None, top_ann
            job_spec = job_tpl.get("spec")
            if not isinstance(job_spec, dict):
                return None, top_ann
            tpl = job_spec.get("template")
        else:
            tpl = spec.get("template")

        if not isinstance(tpl, dict):
            return None, top_ann
        tpl_meta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
        tpl_ann = tpl_meta.get("annotations") if isinstance(tpl_meta.get("annotations"), dict) else {}
        merged_ann = {**top_ann, **tpl_ann}
        pod_spec = tpl.get("spec")
        return (pod_spec if isinstance(pod_spec, dict) else None), merged_ann

    def _check_pod_level(
        self,
        findings: list[AuditFinding],
        kind: str,
        name: str,
        namespace: str,
        pod_spec: dict[str, Any],
        pod_annotations: dict[str, Any],
        doc: ParsedDocument,
    ) -> None:
        # K8S-002: Host namespaces
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if pod_spec.get(flag) is True:
                self._emit(
                    findings,
                    "K8S-002",
                    kind,
                    name,
                    namespace,
                    "",
                    doc.source,
                    doc.start_line,
                    f"PodSpec sets {flag}: true.",
                )

        # K8S-013, K8S-014, K8S-019: Volumes
        volumes = pod_spec.get("volumes")
        if isinstance(volumes, list):
            for vol in volumes:
                if not isinstance(vol, dict):
                    continue
                vname = str(vol.get("name") or "<unnamed-volume>")
                if "hostPath" in vol and isinstance(vol["hostPath"], dict):
                    hpath = str(vol["hostPath"].get("path") or "")
                    self._emit(
                        findings,
                        "K8S-013",
                        kind,
                        name,
                        namespace,
                        "",
                        doc.source,
                        doc.start_line,
                        f"Volume '{vname}' mounts hostPath '{hpath}'.",
                    )
                    lower_path = hpath.lower()
                    if any(marker in lower_path for marker in RUNTIME_SOCKET_MARKERS):
                        self._emit(
                            findings,
                            "K8S-014",
                            kind,
                            name,
                            namespace,
                            "",
                            doc.source,
                            doc.start_line,
                            f"Volume '{vname}' mounts container runtime socket '{hpath}'.",
                        )
                # K8S-019: Restricted PSS volume allowlist
                volume_keys = [k for k in vol.keys() if k != "name"]
                for vk in volume_keys:
                    if vk not in RESTRICTED_ALLOWED_VOLUMES and vk != "hostPath":
                        self._emit(
                            findings,
                            "K8S-019",
                            kind,
                            name,
                            namespace,
                            "",
                            doc.source,
                            doc.start_line,
                            f"Volume '{vname}' uses disallowed volume type '{vk}' under Restricted PSS.",
                        )

        # K8S-015: automountServiceAccountToken
        if pod_spec.get("automountServiceAccountToken") is not False:
            self._emit(
                findings,
                "K8S-015",
                kind,
                name,
                namespace,
                "",
                doc.source,
                doc.start_line,
                "automountServiceAccountToken is not explicitly set to false.",
            )

        # K8S-016: default ServiceAccount
        sa_name = pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount")
        if not sa_name or str(sa_name) == "default":
            self._emit(
                findings,
                "K8S-016",
                kind,
                name,
                namespace,
                "",
                doc.source,
                doc.start_line,
                "Pod uses the 'default' ServiceAccount (serviceAccountName omitted or 'default').",
            )

        pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}

        # K8S-018: Pod-level AppArmor & SELinux
        self._check_apparmor_selinux(findings, kind, name, namespace, "", pod_sc, pod_annotations, doc)

        # K8S-021: Unsafe sysctls
        sysctls = pod_sc.get("sysctls")
        if isinstance(sysctls, list):
            for item in sysctls:
                if isinstance(item, dict):
                    sname = str(item.get("name") or "")
                    if sname and sname not in SAFE_SYSCTLS:
                        self._emit(
                            findings,
                            "K8S-021",
                            kind,
                            name,
                            namespace,
                            "",
                            doc.source,
                            doc.start_line,
                            f"Pod configures unsafe sysctl '{sname}'.",
                        )

        # K8S-022: shareProcessNamespace
        if pod_spec.get("shareProcessNamespace") is True:
            self._emit(
                findings,
                "K8S-022",
                kind,
                name,
                namespace,
                "",
                doc.source,
                doc.start_line,
                "Pod enables shareProcessNamespace: true, exposing sibling container processes.",
            )

    def _check_apparmor_selinux(
        self,
        findings: list[AuditFinding],
        kind: str,
        name: str,
        namespace: str,
        container_name: str,
        sc: dict[str, Any],
        annotations: dict[str, Any],
        doc: ParsedDocument,
    ) -> None:
        # Structured appArmorProfile (Kubernetes 1.30+)
        aa = sc.get("appArmorProfile")
        if isinstance(aa, dict):
            aa_type = str(aa.get("type") or "")
            if aa_type and aa_type not in ("RuntimeDefault", "Localhost"):
                self._emit(
                    findings,
                    "K8S-018",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"appArmorProfile.type is set to unsafe value '{aa_type}'.",
                )

        # Legacy annotation form (only emit once at pod level or matching container)
        if container_name:
            ann_key = f"container.apparmor.security.beta.kubernetes.io/{container_name}"
            ann_val = annotations.get(ann_key)
            if isinstance(ann_val, str) and ann_val not in ("runtime/default",) and not ann_val.startswith("localhost/"):
                self._emit(
                    findings,
                    "K8S-018",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"Legacy AppArmor annotation '{ann_key}' is set to unsafe value '{ann_val}'.",
                )

        # SELinux options
        se = sc.get("seLinuxOptions")
        if isinstance(se, dict):
            se_type = str(se.get("type") or "")
            se_user = str(se.get("user") or "")
            se_role = str(se.get("role") or "")
            if se_type and se_type not in ALLOWED_SELINUX_TYPES:
                self._emit(
                    findings,
                    "K8S-018",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"seLinuxOptions.type '{se_type}' is outside Baseline/Restricted allowlist.",
                )
            if se_user or se_role:
                self._emit(
                    findings,
                    "K8S-018",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    "seLinuxOptions must not set custom user or role fields.",
                )

    def _check_container_level(
        self,
        findings: list[AuditFinding],
        kind: str,
        name: str,
        namespace: str,
        container: dict[str, Any],
        container_name: str,
        container_group: str,
        pod_sc: dict[str, Any],
        pod_annotations: dict[str, Any],
        doc: ParsedDocument,
    ) -> None:
        sc = container.get("securityContext") if isinstance(container.get("securityContext"), dict) else {}
        is_special_container = container_group in ("initContainers", "ephemeralContainers")

        # K8S-001: privileged
        if sc.get("privileged") is True:
            self._emit(
                findings,
                "K8S-001",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"{container_group} entry '{container_name}' sets privileged: true.",
            )
            if is_special_container:
                self._emit(
                    findings,
                    "K8S-017",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"Privileged {container_group} '{container_name}' can bypass runtime hardening.",
                )

        # K8S-017: procMount: Unmasked
        if str(sc.get("procMount") or "Default") != "Default":
            self._emit(
                findings,
                "K8S-017",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' sets procMount={sc.get('procMount')!r} (must be Default).",
            )

        # K8S-003: hostPort
        ports = container.get("ports")
        if isinstance(ports, list):
            for p in ports:
                if isinstance(p, dict) and p.get("hostPort") not in (None, 0):
                    self._emit(
                        findings,
                        "K8S-003",
                        kind,
                        name,
                        namespace,
                        container_name,
                        doc.source,
                        doc.start_line,
                        f"Container '{container_name}' binds hostPort {p.get('hostPort')}.",
                    )

        # K8S-004 & K8S-008: Linux capabilities
        caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
        raw_add = caps.get("add") if isinstance(caps.get("add"), list) else []
        raw_drop = caps.get("drop") if isinstance(caps.get("drop"), list) else []
        added_caps = [str(c).upper() for c in raw_add]
        dropped_caps = {str(c).upper() for c in raw_drop}

        allowed_caps = RESTRICTED_ALLOWED_CAPS if self.profile == "restricted" else BASELINE_ALLOWED_CAPS
        bad_caps = [c for c in added_caps if c not in allowed_caps]
        if bad_caps:
            self._emit(
                findings,
                "K8S-004",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' adds disallowed capabilities: {', '.join(bad_caps)}.",
            )
            if is_special_container and any(c in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE") for c in bad_caps):
                self._emit(
                    findings,
                    "K8S-017",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"{container_group} '{container_name}' adds high-risk capabilities: {', '.join(bad_caps)}.",
                )

        if "ALL" not in dropped_caps:
            self._emit(
                findings,
                "K8S-008",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' does not drop ALL capabilities.",
            )

        # K8S-005: allowPrivilegeEscalation
        if sc.get("allowPrivilegeEscalation") is not False:
            self._emit(
                findings,
                "K8S-005",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' does not set allowPrivilegeEscalation: false.",
            )

        # K8S-006: runAsNonRoot / runAsUser == 0
        eff_run_as_non_root = sc.get("runAsNonRoot")
        if eff_run_as_non_root is None:
            eff_run_as_non_root = pod_sc.get("runAsNonRoot")
        eff_run_as_user = sc.get("runAsUser")
        if eff_run_as_user is None:
            eff_run_as_user = pod_sc.get("runAsUser")

        if eff_run_as_user == 0:
            self._emit(
                findings,
                "K8S-006",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' explicitly configures runAsUser: 0 (root).",
            )
        elif eff_run_as_non_root is not True:
            self._emit(
                findings,
                "K8S-006",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' does not enforce runAsNonRoot: true.",
            )

        # K8S-007: readOnlyRootFilesystem
        if sc.get("readOnlyRootFilesystem") is not True:
            self._emit(
                findings,
                "K8S-007",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' does not set readOnlyRootFilesystem: true.",
            )

        # K8S-009: seccompProfile
        eff_seccomp = sc.get("seccompProfile")
        if not isinstance(eff_seccomp, dict):
            eff_seccomp = pod_sc.get("seccompProfile")
        seccomp_type = str(eff_seccomp.get("type") or "") if isinstance(eff_seccomp, dict) else ""
        if seccomp_type not in ("RuntimeDefault", "Localhost"):
            self._emit(
                findings,
                "K8S-009",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' lacks RuntimeDefault/Localhost seccompProfile (got {seccomp_type or 'none'}).",
            )

        # K8S-010, K8S-011, K8S-022: Container Image Supply Chain
        image = str(container.get("image") or "").strip()
        if image:
            self._check_image_supply_chain(findings, kind, name, namespace, container_name, image, doc)

        # K8S-012: CPU & Memory resource limits (skip ephemeralContainers which do not support resources in older APIs)
        if container_group != "ephemeralContainers":
            resources = container.get("resources") if isinstance(container.get("resources"), dict) else {}
            limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
            missing_limits = [k for k in ("cpu", "memory") if not limits.get(k)]
            if missing_limits:
                self._emit(
                    findings,
                    "K8S-012",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"Container '{container_name}' is missing resources.limits for: {', '.join(missing_limits)}.",
                )

        # K8S-018: Container-level AppArmor/SELinux
        self._check_apparmor_selinux(findings, kind, name, namespace, container_name, sc, pod_annotations, doc)

        # K8S-020: Hardcoded secrets in env
        env_list = container.get("env")
        if isinstance(env_list, list):
            for env_item in env_list:
                if not isinstance(env_item, dict):
                    continue
                env_name = str(env_item.get("name") or "")
                env_val = env_item.get("value")
                if (
                    env_name
                    and isinstance(env_val, str)
                    and env_val.strip() != ""
                    and SENSITIVE_ENV_RE.search(env_name)
                ):
                    self._emit(
                        findings,
                        "K8S-020",
                        kind,
                        name,
                        namespace,
                        container_name,
                        doc.source,
                        doc.start_line,
                        f"Container '{container_name}' sets literal secret value for env '{env_name}'.",
                    )

    def _check_image_supply_chain(
        self,
        findings: list[AuditFinding],
        kind: str,
        name: str,
        namespace: str,
        container_name: str,
        image: str,
        doc: ParsedDocument,
    ) -> None:
        has_digest = bool(SHA256_DIGEST_RE.search(image))
        ref_without_digest = image.split("@", 1)[0]
        last_slash = ref_without_digest.rfind("/")
        last_colon = ref_without_digest.rfind(":")
        has_tag = last_colon > last_slash
        tag = ref_without_digest[last_colon + 1 :] if has_tag else ""

        if not has_digest and (not has_tag or tag == "latest"):
            self._emit(
                findings,
                "K8S-010",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' uses mutable or untagged image '{image}'.",
            )

        if not has_digest:
            self._emit(
                findings,
                "K8S-011",
                kind,
                name,
                namespace,
                container_name,
                doc.source,
                doc.start_line,
                f"Container '{container_name}' image '{image}' is not pinned to an @sha256 digest.",
            )

        if self.allow_registries:
            matched = any(image.startswith(reg + "/") for reg in self.allow_registries)
            if not matched:
                self._emit(
                    findings,
                    "K8S-022",
                    kind,
                    name,
                    namespace,
                    container_name,
                    doc.source,
                    doc.start_line,
                    f"Container '{container_name}' pulls image '{image}' from an unapproved registry.",
                )

    @staticmethod
    def _compute_score(findings: list[AuditFinding]) -> int:
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        return max(0, 100 - penalty)


# =============================================================================
# Section 4: Text Formatter & CLI Entrypoint
# =============================================================================


def format_text_report(report: AuditReport) -> str:
    counts = report.severity_counts()
    lines = [
        f"Kubernetes YAML Security Audit Report (profile={report.profile})",
        f"Files: {report.files_scanned} | Documents: {report.documents_parsed} | Workloads: {report.workloads_audited}",
        f"Security Score: {report.score}/100 | Findings: {len(report.findings)} "
        f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})",
        "-" * 78,
    ]
    if report.parse_errors:
        lines.append("PARSE ERRORS:")
        for err in report.parse_errors:
            lines.append(f"  [ERROR] {err['source']}:{err['line']} - {err['error']}")
        lines.append("-" * 78)

    if not report.findings:
        lines.append("PASS: No security policy violations detected.")
    else:
        for f in report.findings:
            target = f"{f.resource_kind}/{f.namespace}/{f.resource_name}"
            if f.container:
                target += f":{f.container}"
            lines.append(f"[{f.severity:8s}] {f.rule_id} ({f.source}:{f.line}) {target}")
            lines.append(f"           {f.message}")
            lines.append(f"           Fix: {f.remediation}")
    return "\n".join(lines)


def evaluate_exit_code(report: AuditReport, fail_on: str, min_score: int) -> int:
    """Return 0 if policy gate passes, 1 on security violation, 2 on parse error."""
    if report.parse_errors:
        return 2
    if report.score < min_score:
        return 1
    if fail_on != "none":
        threshold = SEVERITY_ORDER[fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
            return 1
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kube_yaml_security_auditor",
        description="Zero-dependency Kubernetes Pod Security Standards & Supply-Chain YAML auditor.",
    )
    parser.add_argument("paths", nargs="+", help="YAML manifest files or directories to scan.")
    parser.add_argument(
        "--profile",
        choices=("baseline", "restricted"),
        default="restricted",
        help="Pod Security Standards profile to enforce (default: restricted).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Optional file path to write the rendered report (defaults to stdout).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Fail CI gate (exit code 1) if any finding meets or exceeds this severity.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Fail CI gate (exit code 1) if security score drops below this value (0-100).",
    )
    parser.add_argument(
        "--ignore-rules",
        default="",
        help="Comma-separated list of rule IDs to suppress (e.g., K8S-011,K8S-015).",
    )
    parser.add_argument(
        "--allow-registries",
        default="",
        help="Comma-separated list of approved container registry prefixes.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    ignore_rules = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
    allow_registries = tuple(r.strip() for r in args.allow_registries.split(",") if r.strip())

    auditor = KubeYAMLSecurityAuditor(
        profile=args.profile,
        ignore_rules=ignore_rules,
        allow_registries=allow_registries,
    )
    report = auditor.audit_paths(args.paths)

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(report.to_sarif(), indent=2)
    else:
        rendered = format_text_report(report)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return evaluate_exit_code(report, fail_on=args.fail_on, min_score=args.min_score)


if __name__ == "__main__":
    sys.exit(main())
