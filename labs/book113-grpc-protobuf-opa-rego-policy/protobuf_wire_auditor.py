#!/usr/bin/env python3
"""
protobuf_wire_auditor.py — Zero-Dependency Protocol Buffers Wire-Format Analyzer,
Recursive-Descent .proto AST Parser, 20-Rule Governance Auditor (PROTO-001..PROTO-020),
and Backward/Forward Wire Compatibility Diff Engine.

Companion engineering suite for Book113 (LS-51 ProtoGate Pro).
Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Wire Format Constants & Scalar Type Classification
# ---------------------------------------------------------------------------

WIRE_VARINT = 0  # int32, int64, uint32, uint64, sint32, sint64, bool, enum
WIRE_I64 = 1     # fixed64, sfixed64, double
WIRE_LEN = 2     # string, bytes, embedded messages, packed repeated fields, map entries
WIRE_SGROUP = 3  # deprecated proto2 start group
WIRE_EGROUP = 4  # deprecated proto2 end group
WIRE_I32 = 5     # fixed32, sfixed32, float

WIRE_TYPE_NAMES: Dict[int, str] = {
    WIRE_VARINT: "VARINT",
    WIRE_I64: "I64",
    WIRE_LEN: "LEN",
    WIRE_SGROUP: "SGROUP",
    WIRE_EGROUP: "EGROUP",
    WIRE_I32: "I32",
}

SCALAR_WIRE_TYPES: Dict[str, int] = {
    "int32": WIRE_VARINT,
    "int64": WIRE_VARINT,
    "uint32": WIRE_VARINT,
    "uint64": WIRE_VARINT,
    "sint32": WIRE_VARINT,
    "sint64": WIRE_VARINT,
    "bool": WIRE_VARINT,
    "fixed64": WIRE_I64,
    "sfixed64": WIRE_I64,
    "double": WIRE_I64,
    "string": WIRE_LEN,
    "bytes": WIRE_LEN,
    "fixed32": WIRE_I32,
    "sfixed32": WIRE_I32,
    "float": WIRE_I32,
}

# Scalar types legal as map<K, V> keys per Protobuf language specification
VALID_MAP_KEY_TYPES: Set[str] = {
    "int32", "int64", "uint32", "uint64", "sint32", "sint64",
    "fixed32", "fixed64", "sfixed32", "sfixed64", "bool", "string",
}

# Packable scalar types (all numeric/bool/enum, never string/bytes/message)
PACKABLE_SCALAR_TYPES: Set[str] = {
    "int32", "int64", "uint32", "uint64", "sint32", "sint64", "bool",
    "fixed64", "sfixed64", "double", "fixed32", "sfixed32", "float",
}

# Wire-compatible groups: changing between types within the same group preserves
# bit-level interpretation (barring truncation if 64->32 overflows).
WIRE_COMPAT_GROUPS: List[Set[str]] = [
    {"int32", "uint32", "int64", "uint64", "bool"},
    {"sint32", "sint64"},
    {"fixed32", "sfixed32"},
    {"fixed64", "sfixed64"},
    {"string", "bytes"},
]

MAX_FIELD_NUMBER = (1 << 29) - 1  # 536,870,911
RESERVED_IMPL_START = 19000
RESERVED_IMPL_END = 19999


# ---------------------------------------------------------------------------
# Byte-Level Wire Format Codec (Varint, ZigZag, Tag, Frame Stream)
# ---------------------------------------------------------------------------

class WireDecodeError(ValueError):
    """Raised on malformed, truncated, or out-of-range Protobuf wire payloads."""


def zigzag_encode_32(value: int) -> int:
    if not -(1 << 31) <= value < (1 << 31):
        raise ValueError(f"sint32 out of range: {value}")
    return ((value << 1) ^ (value >> 31)) & 0xFFFFFFFF


def zigzag_decode_32(encoded: int) -> int:
    if not 0 <= encoded <= 0xFFFFFFFF:
        raise WireDecodeError(f"unsigned 32-bit zigzag value out of range: {encoded}")
    return (encoded >> 1) ^ -(encoded & 1)


def zigzag_encode_64(value: int) -> int:
    if not -(1 << 63) <= value < (1 << 63):
        raise ValueError(f"sint64 out of range: {value}")
    return ((value << 1) ^ (value >> 63)) & 0xFFFFFFFFFFFFFFFF


def zigzag_decode_64(encoded: int) -> int:
    if not 0 <= encoded <= 0xFFFFFFFFFFFFFFFF:
        raise WireDecodeError(f"unsigned 64-bit zigzag value out of range: {encoded}")
    return (encoded >> 1) ^ -(encoded & 1)


def encode_varint(value: int) -> bytes:
    """Encode an integer as unsigned 64-bit base-128 LEB128 varint (two's complement for negatives)."""
    if value < 0:
        value &= 0xFFFFFFFFFFFFFFFF
    if value > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"Varint exceeds 64-bit unsigned range: {value}")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def decode_varint(buf: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode base-128 varint starting at offset; returns (value, next_offset)."""
    result = 0
    shift = 0
    pos = offset
    length = len(buf)
    while pos < length:
        byte = buf[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise WireDecodeError(f"Varint overflow at offset {offset} (>64 bits)")
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift >= 70:
            raise WireDecodeError(f"Varint exceeds maximum 10-byte length at offset {offset}")
    raise WireDecodeError(f"Truncated varint starting at offset {offset}")


def encode_tag(field_number: int, wire_type: int) -> bytes:
    if field_number <= 0 or field_number > MAX_FIELD_NUMBER:
        raise ValueError(f"Illegal field number: {field_number}")
    if RESERVED_IMPL_START <= field_number <= RESERVED_IMPL_END:
        raise ValueError(f"Field number {field_number} falls in reserved Protobuf range 19000..19999")
    if wire_type not in WIRE_TYPE_NAMES:
        raise ValueError(f"Unsupported wire type: {wire_type}")
    return encode_varint((field_number << 3) | wire_type)


def decode_tag(buf: bytes, offset: int = 0) -> Tuple[int, int, int]:
    """Return (field_number, wire_type, next_offset)."""
    tag_val, next_off = decode_varint(buf, offset)
    wire_type = tag_val & 0x07
    field_number = tag_val >> 3
    if field_number <= 0 or field_number > MAX_FIELD_NUMBER:
        raise WireDecodeError(f"Decoded invalid field number {field_number} at offset {offset}")
    if wire_type not in WIRE_TYPE_NAMES:
        raise WireDecodeError(f"Decoded invalid wire type {wire_type} at offset {offset}")
    return field_number, wire_type, next_off


def encode_field(field_number: int, wire_type: int, value: Any) -> bytes:
    """Encode a single field tag + payload into raw Protobuf wire bytes."""
    tag = encode_tag(field_number, wire_type)
    if wire_type == WIRE_VARINT:
        return tag + encode_varint(int(value))
    if wire_type == WIRE_I64:
        if isinstance(value, float):
            return tag + struct.pack("<d", value)
        return tag + struct.pack("<Q", int(value) & 0xFFFFFFFFFFFFFFFF)
    if wire_type == WIRE_I32:
        if isinstance(value, float):
            return tag + struct.pack("<f", value)
        return tag + struct.pack("<I", int(value) & 0xFFFFFFFF)
    if wire_type == WIRE_LEN:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        return tag + encode_varint(len(raw)) + raw
    raise ValueError(f"Encoding wire type {wire_type} is not supported")


def encode_packed_varints(field_number: int, values: Sequence[int]) -> bytes:
    payload = b"".join(encode_varint(v) for v in values)
    return encode_field(field_number, WIRE_LEN, payload)


def decode_packed_varints(payload: bytes) -> List[int]:
    out: List[int] = []
    pos = 0
    while pos < len(payload):
        val, pos = decode_varint(payload, pos)
        out.append(val)
    return out


def decode_packed_fixed32(payload: bytes, signed: bool = False, as_float: bool = False) -> List[Any]:
    if len(payload) % 4 != 0:
        raise WireDecodeError(f"Packed fixed32 length {len(payload)} is not divisible by 4")
    fmt = "<f" if as_float else ("<i" if signed else "<I")
    return [struct.unpack_from(fmt, payload, i)[0] for i in range(0, len(payload), 4)]


def decode_packed_fixed64(payload: bytes, signed: bool = False, as_double: bool = False) -> List[Any]:
    if len(payload) % 8 != 0:
        raise WireDecodeError(f"Packed fixed64 length {len(payload)} is not divisible by 8")
    fmt = "<d" if as_double else ("<q" if signed else "<Q")
    return [struct.unpack_from(fmt, payload, i)[0] for i in range(0, len(payload), 8)]


@dataclass
class WireField:
    field_number: int
    wire_type: int
    offset: int
    byte_length: int
    raw_value: Any
    wire_type_name: str = ""

    def __post_init__(self) -> None:
        if not self.wire_type_name:
            self.wire_type_name = WIRE_TYPE_NAMES.get(self.wire_type, "UNKNOWN")


def decode_wire_stream(buf: bytes, max_fields: int = 10000) -> List[WireField]:
    """Decode an entire raw Protobuf message buffer into WireField records."""
    fields: List[WireField] = []
    pos = 0
    total = len(buf)
    while pos < total:
        if len(fields) >= max_fields:
            raise WireDecodeError(f"Exceeded max_fields safety limit ({max_fields})")
        start = pos
        fnum, wtype, pos = decode_tag(buf, pos)
        if wtype == WIRE_VARINT:
            val, pos = decode_varint(buf, pos)
        elif wtype == WIRE_I64:
            if pos + 8 > total:
                raise WireDecodeError(f"Truncated I64 field #{fnum} at offset {pos}")
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        elif wtype == WIRE_I32:
            if pos + 4 > total:
                raise WireDecodeError(f"Truncated I32 field #{fnum} at offset {pos}")
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        elif wtype == WIRE_LEN:
            length, pos = decode_varint(buf, pos)
            if pos + length > total:
                raise WireDecodeError(f"Truncated LEN field #{fnum} (declared {length}B, remaining {total - pos}B)")
            val = buf[pos : pos + length]
            pos += length
        elif wtype in (WIRE_SGROUP, WIRE_EGROUP):
            val = b""
        else:
            raise WireDecodeError(f"Unsupported wire type {wtype}")
        fields.append(WireField(fnum, wtype, start, pos - start, val))
    return fields


# ---------------------------------------------------------------------------
# .proto Lexer & Recursive-Descent AST Parser
# ---------------------------------------------------------------------------

@dataclass
class Token:
    kind: str   # IDENT, INT, STRING, SYMBOL, EOF
    value: str
    line: int
    col: int


class ProtoParseError(ValueError):
    """Raised when .proto syntax is malformed."""


def tokenize_proto(source: str) -> List[Token]:
    tokens: List[Token] = []
    i = 0
    n = len(source)
    line = 1
    col = 1

    while i < n:
        ch = source[i]
        # Whitespace
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        # Line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            col += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1
            i += 2
            col += 2
            continue
        # String literal
        if ch in ('"', "'"):
            quote = ch
            start_line, start_col = line, col
            i += 1
            col += 1
            chars: List[str] = []
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    chars.append(source[i + 1])
                    i += 2
                    col += 2
                else:
                    if source[i] == "\n":
                        line += 1
                        col = 1
                    else:
                        col += 1
                    chars.append(source[i])
                    i += 1
            if i >= n:
                raise ProtoParseError(f"Unterminated string literal at line {start_line}:{start_col}")
            i += 1
            col += 1
            tokens.append(Token("STRING", "".join(chars), start_line, start_col))
            continue
        # Integer (decimal or hex, optionally negative)
        if ch.isdigit() or (ch == "-" and i + 1 < n and source[i + 1].isdigit()):
            start_col = col
            start = i
            if ch == "-":
                i += 1
                col += 1
            if i + 1 < n and source[i] == "0" and source[i + 1] in ("x", "X"):
                i += 2
                col += 2
                while i < n and source[i] in "0123456789abcdefABCDEF":
                    i += 1
                    col += 1
            else:
                while i < n and source[i].isdigit():
                    i += 1
                    col += 1
            tokens.append(Token("INT", source[start:i], line, start_col))
            continue
        # Identifier or dotted qualified identifier
        if ch.isalpha() or ch == "_" or (ch == "." and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_")):
            start_col = col
            start = i
            while i < n and (source[i].isalnum() or source[i] in "_."):
                i += 1
                col += 1
            tokens.append(Token("IDENT", source[start:i], line, start_col))
            continue
        # Punctuation symbol
        if ch in "{}()[];=,<>.+-/:":
            tokens.append(Token("SYMBOL", ch, line, col))
            i += 1
            col += 1
            continue
        raise ProtoParseError(f"Unexpected character {ch!r} at line {line}:{col}")

    tokens.append(Token("EOF", "", line, col))
    return tokens


@dataclass
class ProtoField:
    name: str
    field_type: str
    number: int
    label: str = "singular"          # singular, optional, repeated, required, map, oneof
    map_key_type: Optional[str] = None
    map_val_type: Optional[str] = None
    oneof_name: Optional[str] = None
    options: Dict[str, str] = field(default_factory=dict)
    line: int = 0


@dataclass
class ProtoEnumValue:
    name: str
    number: int
    options: Dict[str, str] = field(default_factory=dict)
    line: int = 0


@dataclass
class ProtoEnum:
    name: str
    full_name: str
    values: List[ProtoEnumValue] = field(default_factory=list)
    options: Dict[str, str] = field(default_factory=dict)
    reserved_ranges: List[Tuple[int, int]] = field(default_factory=list)
    reserved_names: Set[str] = field(default_factory=set)
    line: int = 0


@dataclass
class ProtoOneof:
    name: str
    fields: List[ProtoField] = field(default_factory=list)
    line: int = 0


@dataclass
class ProtoMessage:
    name: str
    full_name: str
    fields: List[ProtoField] = field(default_factory=list)
    oneofs: List[ProtoOneof] = field(default_factory=list)
    nested_messages: List["ProtoMessage"] = field(default_factory=list)
    nested_enums: List[ProtoEnum] = field(default_factory=list)
    reserved_ranges: List[Tuple[int, int]] = field(default_factory=list)
    reserved_names: Set[str] = field(default_factory=set)
    options: Dict[str, str] = field(default_factory=dict)
    line: int = 0

    def all_fields(self) -> List[ProtoField]:
        out = list(self.fields)
        for oo in self.oneofs:
            out.extend(oo.fields)
        return out


@dataclass
class ProtoRPC:
    name: str
    request_type: str
    response_type: str
    client_streaming: bool = False
    server_streaming: bool = False
    options: Dict[str, str] = field(default_factory=dict)
    line: int = 0


@dataclass
class ProtoService:
    name: str
    full_name: str
    rpcs: List[ProtoRPC] = field(default_factory=list)
    options: Dict[str, str] = field(default_factory=dict)
    line: int = 0


@dataclass
class ProtoFile:
    filename: str
    syntax: Optional[str] = None
    edition: Optional[str] = None
    package: Optional[str] = None
    imports: List[str] = field(default_factory=list)
    options: Dict[str, str] = field(default_factory=dict)
    messages: List[ProtoMessage] = field(default_factory=list)
    enums: List[ProtoEnum] = field(default_factory=list)
    services: List[ProtoService] = field(default_factory=list)
    raw_source: str = ""

    def iter_all_messages(self) -> Iterable[ProtoMessage]:
        def _walk(msgs: Sequence[ProtoMessage]) -> Iterable[ProtoMessage]:
            for m in msgs:
                yield m
                yield from _walk(m.nested_messages)
        return _walk(self.messages)

    def iter_all_enums(self) -> Iterable[ProtoEnum]:
        yield from self.enums
        for m in self.iter_all_messages():
            yield from m.nested_enums

    def find_message(self, name: str) -> Optional[ProtoMessage]:
        short = name.split(".")[-1]
        for m in self.iter_all_messages():
            if m.full_name == name or m.name == name or m.name == short:
                return m
        return None


class ProtoParser:
    """Recursive-descent parser for proto2, proto3, and Protobuf Editions files."""

    def __init__(self, tokens: List[Token], filename: str = "schema.proto", raw_source: str = "") -> None:
        self.tokens = tokens
        self.pos = 0
        self.filename = filename
        self.raw_source = raw_source

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def consume(self, expected_kind: Optional[str] = None, expected_val: Optional[str] = None) -> Token:
        tok = self.peek()
        if expected_kind and tok.kind != expected_kind:
            raise ProtoParseError(f"Expected {expected_kind}, got {tok.kind}({tok.value!r}) at line {tok.line}")
        if expected_val and tok.value != expected_val:
            raise ProtoParseError(f"Expected {expected_val!r}, got {tok.value!r} at line {tok.line}")
        self.pos += 1
        return tok

    def match(self, val: str) -> bool:
        if self.peek().value == val:
            self.pos += 1
            return True
        return False

    def parse(self) -> ProtoFile:
        pf = ProtoFile(filename=self.filename, raw_source=self.raw_source)
        while self.peek().kind != "EOF":
            tok = self.peek()
            if tok.value == ";":
                self.consume()
                continue
            if tok.kind == "IDENT" and tok.value == "syntax":
                self.consume()
                self.consume("SYMBOL", "=")
                pf.syntax = self.consume("STRING").value
                self.consume("SYMBOL", ";")
            elif tok.kind == "IDENT" and tok.value == "edition":
                self.consume()
                self.consume("SYMBOL", "=")
                pf.edition = self.consume("STRING").value
                self.consume("SYMBOL", ";")
            elif tok.kind == "IDENT" and tok.value == "package":
                self.consume()
                pf.package = self.consume("IDENT").value
                self.consume("SYMBOL", ";")
            elif tok.kind == "IDENT" and tok.value == "import":
                self.consume()
                if self.peek().value in ("public", "weak"):
                    self.consume()
                pf.imports.append(self.consume("STRING").value)
                self.consume("SYMBOL", ";")
            elif tok.kind == "IDENT" and tok.value == "option":
                k, v = self._parse_option_stmt()
                pf.options[k] = v
            elif tok.kind == "IDENT" and tok.value == "message":
                prefix = f"{pf.package}." if pf.package else ""
                pf.messages.append(self._parse_message(prefix))
            elif tok.kind == "IDENT" and tok.value == "enum":
                prefix = f"{pf.package}." if pf.package else ""
                pf.enums.append(self._parse_enum(prefix))
            elif tok.kind == "IDENT" and tok.value == "service":
                prefix = f"{pf.package}." if pf.package else ""
                pf.services.append(self._parse_service(prefix))
            else:
                # Skip unknown top-level declaration safely
                self.consume()
        return pf

    def _parse_option_name(self) -> str:
        parts: List[str] = []
        while self.peek().kind != "EOF" and self.peek().value not in ("=", ";", ",", "]"):
            tok = self.consume()
            parts.append(tok.value)
        return "".join(parts)

    def _parse_option_value(self) -> str:
        if self.peek().value == "{":
            depth = 0
            parts: List[str] = []
            while self.peek().kind != "EOF":
                tok = self.consume()
                parts.append(tok.value)
                if tok.value == "{":
                    depth += 1
                elif tok.value == "}":
                    depth -= 1
                    if depth == 0:
                        break
            return " ".join(parts)
        tok = self.consume()
        return tok.value

    def _parse_option_stmt(self) -> Tuple[str, str]:
        self.consume("IDENT", "option")
        key = self._parse_option_name()
        self.consume("SYMBOL", "=")
        val = self._parse_option_value()
        self.match(";")
        return key, val

    def _parse_inline_options(self) -> Dict[str, str]:
        opts: Dict[str, str] = {}
        if not self.match("["):
            return opts
        while self.peek().kind != "EOF" and self.peek().value != "]":
            k = self._parse_option_name()
            self.consume("SYMBOL", "=")
            v = self._parse_option_value()
            opts[k] = v
            self.match(",")
        self.consume("SYMBOL", "]")
        return opts

    def _parse_reserved(self, ranges_out: List[Tuple[int, int]], names_out: Set[str]) -> None:
        self.consume("IDENT", "reserved")
        while self.peek().kind != "EOF" and self.peek().value != ";":
            tok = self.peek()
            if tok.kind == "STRING":
                names_out.add(self.consume("STRING").value)
            elif tok.kind == "INT":
                start = int(self.consume("INT").value, 0)
                end = start
                if self.peek().kind == "IDENT" and self.peek().value == "to":
                    self.consume()
                    if self.peek().kind == "IDENT" and self.peek().value == "max":
                        self.consume()
                        end = MAX_FIELD_NUMBER
                    else:
                        end = int(self.consume("INT").value, 0)
                ranges_out.append((start, end))
            elif tok.kind == "IDENT":
                # Protobuf Editions allows bare identifier names in reserved
                names_out.add(self.consume("IDENT").value)
            else:
                self.consume()
            self.match(",")
        self.consume("SYMBOL", ";")

    def _parse_enum(self, prefix: str) -> ProtoEnum:
        kw = self.consume("IDENT", "enum")
        name = self.consume("IDENT").value
        en = ProtoEnum(name=name, full_name=f"{prefix}{name}", line=kw.line)
        self.consume("SYMBOL", "{")
        while self.peek().kind != "EOF" and self.peek().value != "}":
            tok = self.peek()
            if tok.value == ";":
                self.consume()
            elif tok.kind == "IDENT" and tok.value == "option":
                k, v = self._parse_option_stmt()
                en.options[k] = v
            elif tok.kind == "IDENT" and tok.value == "reserved":
                self._parse_reserved(en.reserved_ranges, en.reserved_names)
            elif tok.kind == "IDENT":
                vtok = self.consume("IDENT")
                self.consume("SYMBOL", "=")
                num = int(self.consume("INT").value, 0)
                opts = self._parse_inline_options()
                self.consume("SYMBOL", ";")
                en.values.append(ProtoEnumValue(name=vtok.value, number=num, options=opts, line=vtok.line))
            else:
                self.consume()
        self.consume("SYMBOL", "}")
        return en

    def _parse_field(self, oneof_name: Optional[str] = None) -> ProtoField:
        start_tok = self.peek()
        label = "oneof" if oneof_name else "singular"
        if start_tok.kind == "IDENT" and start_tok.value in ("optional", "repeated", "required"):
            label = self.consume().value
        if self.peek().kind == "IDENT" and self.peek().value == "map":
            self.consume("IDENT", "map")
            self.consume("SYMBOL", "<")
            ktype = self.consume("IDENT").value
            self.consume("SYMBOL", ",")
            vtype = self.consume("IDENT").value
            self.consume("SYMBOL", ">")
            fname = self.consume("IDENT").value
            self.consume("SYMBOL", "=")
            fnum = int(self.consume("INT").value, 0)
            opts = self._parse_inline_options()
            self.consume("SYMBOL", ";")
            return ProtoField(
                name=fname,
                field_type=f"map<{ktype},{vtype}>",
                number=fnum,
                label="map",
                map_key_type=ktype,
                map_val_type=vtype,
                oneof_name=oneof_name,
                options=opts,
                line=start_tok.line,
            )
        ftype = self.consume("IDENT").value
        fname = self.consume("IDENT").value
        self.consume("SYMBOL", "=")
        fnum = int(self.consume("INT").value, 0)
        opts = self._parse_inline_options()
        self.consume("SYMBOL", ";")
        return ProtoField(
            name=fname,
            field_type=ftype,
            number=fnum,
            label=label,
            oneof_name=oneof_name,
            options=opts,
            line=start_tok.line,
        )

    def _parse_oneof(self) -> ProtoOneof:
        kw = self.consume("IDENT", "oneof")
        name = self.consume("IDENT").value
        oo = ProtoOneof(name=name, line=kw.line)
        self.consume("SYMBOL", "{")
        while self.peek().kind != "EOF" and self.peek().value != "}":
            tok = self.peek()
            if tok.value == ";":
                self.consume()
            elif tok.kind == "IDENT" and tok.value == "option":
                self._parse_option_stmt()
            else:
                oo.fields.append(self._parse_field(oneof_name=name))
        self.consume("SYMBOL", "}")
        return oo

    def _parse_message(self, prefix: str) -> ProtoMessage:
        kw = self.consume("IDENT", "message")
        name = self.consume("IDENT").value
        full_name = f"{prefix}{name}"
        msg = ProtoMessage(name=name, full_name=full_name, line=kw.line)
        self.consume("SYMBOL", "{")
        nested_prefix = f"{full_name}."
        while self.peek().kind != "EOF" and self.peek().value != "}":
            tok = self.peek()
            if tok.value == ";":
                self.consume()
            elif tok.kind == "IDENT" and tok.value == "message":
                msg.nested_messages.append(self._parse_message(nested_prefix))
            elif tok.kind == "IDENT" and tok.value == "enum":
                msg.nested_enums.append(self._parse_enum(nested_prefix))
            elif tok.kind == "IDENT" and tok.value == "oneof":
                msg.oneofs.append(self._parse_oneof())
            elif tok.kind == "IDENT" and tok.value == "reserved":
                self._parse_reserved(msg.reserved_ranges, msg.reserved_names)
            elif tok.kind == "IDENT" and tok.value == "option":
                k, v = self._parse_option_stmt()
                msg.options[k] = v
            elif tok.kind == "IDENT" and tok.value == "extensions":
                while self.peek().kind != "EOF" and self.peek().value != ";":
                    self.consume()
                self.match(";")
            else:
                msg.fields.append(self._parse_field())
        self.consume("SYMBOL", "}")
        return msg

    def _parse_service(self, prefix: str) -> ProtoService:
        kw = self.consume("IDENT", "service")
        name = self.consume("IDENT").value
        svc = ProtoService(name=name, full_name=f"{prefix}{name}", line=kw.line)
        self.consume("SYMBOL", "{")
        while self.peek().kind != "EOF" and self.peek().value != "}":
            tok = self.peek()
            if tok.value == ";":
                self.consume()
            elif tok.kind == "IDENT" and tok.value == "option":
                k, v = self._parse_option_stmt()
                svc.options[k] = v
            elif tok.kind == "IDENT" and tok.value == "rpc":
                svc.rpcs.append(self._parse_rpc())
            else:
                self.consume()
        self.consume("SYMBOL", "}")
        return svc

    def _parse_rpc(self) -> ProtoRPC:
        kw = self.consume("IDENT", "rpc")
        name = self.consume("IDENT").value
        self.consume("SYMBOL", "(")
        c_stream = False
        if self.peek().kind == "IDENT" and self.peek().value == "stream":
            self.consume()
            c_stream = True
        req_type = self.consume("IDENT").value
        self.consume("SYMBOL", ")")
        self.consume("IDENT", "returns")
        self.consume("SYMBOL", "(")
        s_stream = False
        if self.peek().kind == "IDENT" and self.peek().value == "stream":
            self.consume()
            s_stream = True
        resp_type = self.consume("IDENT").value
        self.consume("SYMBOL", ")")
        opts: Dict[str, str] = {}
        if self.match("{"):
            while self.peek().kind != "EOF" and self.peek().value != "}":
                if self.peek().value == ";":
                    self.consume()
                elif self.peek().kind == "IDENT" and self.peek().value == "option":
                    k, v = self._parse_option_stmt()
                    opts[k] = v
                else:
                    self.consume()
            self.consume("SYMBOL", "}")
        else:
            self.match(";")
        return ProtoRPC(
            name=name,
            request_type=req_type,
            response_type=resp_type,
            client_streaming=c_stream,
            server_streaming=s_stream,
            options=opts,
            line=kw.line,
        )


def parse_proto(source: str, filename: str = "schema.proto") -> ProtoFile:
    tokens = tokenize_proto(source)
    return ProtoParser(tokens, filename=filename, raw_source=source).parse()


# ---------------------------------------------------------------------------
# 20-Rule Protobuf & gRPC Contract Auditor + Wire Compatibility Diff Engine
# ---------------------------------------------------------------------------

@dataclass
class ProtoFinding:
    rule_id: str
    severity: str   # CRITICAL, HIGH, MEDIUM, LOW
    title: str
    detail: str
    remediation: str
    location: str
    line: int = 1


@dataclass
class ProtoAuditReport:
    filename: str
    package: Optional[str]
    syntax_or_edition: str
    message_count: int
    enum_count: int
    service_count: int
    rpc_count: int
    findings: List[ProtoFinding] = field(default_factory=list)
    score: int = 100
    exit_code: int = 0
    passed: bool = True

    def rule_ids(self) -> Set[str]:
        return {f.rule_id for f in self.findings}


_SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2}
_SNAKE_CASE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_PASCAL_CASE_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
_VERSIONED_PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*\.v[0-9]+(alpha[0-9]*|beta[0-9]*)?$")
_MUTATING_RPC_PREFIXES = (
    "Create", "Transfer", "Charge", "Pay", "Withdraw", "Deposit",
    "Update", "Delete", "Cancel", "Revoke", "Issue", "Mint", "Refund",
)
_IDEMPOTENCY_FIELD_NAMES = {
    "idempotency_key", "request_id", "dedup_key", "client_request_id", "operation_id",
}
_FLOW_CONTROL_FIELD_NAMES = {
    "page_size", "max_batch_size", "cursor", "resume_token", "window_size",
    "max_inflight", "credit", "chunk_size", "heartbeat_interval_ms",
}
_PRIMARY_ID_NAMES = {"id", "uuid", "tenant_id", "request_id", "account_id", "user_id"}


def _camel_to_upper_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).upper()


def _wire_type_of_field(f: ProtoField, enum_names: Set[str]) -> int:
    if f.label == "map":
        return WIRE_LEN
    if f.field_type in SCALAR_WIRE_TYPES:
        return SCALAR_WIRE_TYPES[f.field_type]
    short = f.field_type.split(".")[-1]
    if f.field_type in enum_names or short in enum_names:
        return WIRE_VARINT
    return WIRE_LEN  # Embedded message


def are_types_wire_compatible(old_type: str, new_type: str, old_enums: Set[str], new_enums: Set[str]) -> bool:
    if old_type == new_type:
        return True
    old_is_enum = old_type in old_enums or old_type.split(".")[-1] in old_enums
    new_is_enum = new_type in new_enums or new_type.split(".")[-1] in new_enums
    if old_is_enum and new_type in {"int32", "uint32", "int64", "uint64"}:
        return True
    if new_is_enum and old_type in {"int32", "uint32", "int64", "uint64"}:
        return True
    if old_is_enum and new_is_enum:
        return True
    for grp in WIRE_COMPAT_GROUPS:
        if old_type in grp and new_type in grp:
            return True
    return False


def _finalize_proto_report(pf: ProtoFile, findings: List[ProtoFinding]) -> ProtoAuditReport:
    penalty = sum(_SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    severities = {f.severity for f in findings}
    if "CRITICAL" in severities or "HIGH" in severities:
        exit_code = 2
    elif "MEDIUM" in severities:
        exit_code = 1
    else:
        exit_code = 0
    return ProtoAuditReport(
        filename=pf.filename,
        package=pf.package,
        syntax_or_edition=pf.syntax or (f"edition:{pf.edition}" if pf.edition else "unspecified"),
        message_count=sum(1 for _ in pf.iter_all_messages()),
        enum_count=sum(1 for _ in pf.iter_all_enums()),
        service_count=len(pf.services),
        rpc_count=sum(len(s.rpcs) for s in pf.services),
        findings=findings,
        score=score,
        exit_code=exit_code,
        passed=(exit_code == 0),
    )


class ProtobufWireAuditor:
    """20-Rule Protobuf & gRPC Contract Auditor (PROTO-001 through PROTO-020)."""

    def audit_schema(self, source: str, filename: str = "schema.proto") -> ProtoAuditReport:
        pf = parse_proto(source, filename=filename)
        findings: List[ProtoFinding] = []
        raw_lines = source.splitlines()

        # PROTO-004: Missing syntax/edition or legacy proto2
        if not pf.syntax and not pf.edition:
            findings.append(ProtoFinding(
                rule_id="PROTO-004",
                severity="HIGH",
                title="Missing syntax or edition declaration",
                detail="File omits explicit syntax = \"proto3\" or edition = \"2023\" declaration; compilers default to legacy proto2 semantics.",
                remediation="Declare `syntax = \"proto3\";` or `edition = \"2023\";` on line 1.",
                location=filename,
                line=1,
            ))
        elif pf.syntax == "proto2":
            findings.append(ProtoFinding(
                rule_id="PROTO-004",
                severity="HIGH",
                title="Legacy proto2 syntax detected",
                detail="File uses legacy `syntax = \"proto2\"`, which permits hazardous `required` fields and unpacked repeated defaults.",
                remediation="Migrate to `syntax = \"proto3\"` or `edition = \"2023\"` with explicit field presence.",
                location=filename,
                line=1,
            ))

        # PROTO-005: Missing or unversioned package declaration
        if not pf.package or not _VERSIONED_PKG_RE.match(pf.package):
            findings.append(ProtoFinding(
                rule_id="PROTO-005",
                severity="HIGH",
                title="Package missing or not version-qualified",
                detail=f"Package {pf.package!r} does not conform to `<org>.<domain>.v<N>` versioning discipline.",
                remediation="Declare a versioned package such as `package acme.payments.v1;` to isolate breaking schema lines.",
                location=filename,
                line=1,
            ))

        # Collect request message names referenced by services (for PROTO-011)
        request_msg_names: Set[str] = set()
        for svc in pf.services:
            for rpc in svc.rpcs:
                request_msg_names.add(rpc.request_type.split(".")[-1])

        # Message-level checks (PROTO-001, 002, 003, 008, 009, 010, 011, 012)
        for msg in pf.iter_all_messages():
            if not _PASCAL_CASE_RE.match(msg.name):
                findings.append(ProtoFinding(
                    rule_id="PROTO-009",
                    severity="MEDIUM",
                    title="Message naming drift (expected PascalCase)",
                    detail=f"Message `{msg.full_name}` violates canonical PascalCase convention.",
                    remediation=f"Rename `{msg.name}` to strict PascalCase.",
                    location=f"{filename}:{msg.full_name}",
                    line=msg.line,
                ))

            seen_numbers: Dict[int, ProtoField] = {}
            all_fields = msg.all_fields()

            for f in all_fields:
                # PROTO-001: Out-of-bounds or reserved 19000..19999
                if f.number <= 0 or f.number > MAX_FIELD_NUMBER or (RESERVED_IMPL_START <= f.number <= RESERVED_IMPL_END):
                    findings.append(ProtoFinding(
                        rule_id="PROTO-001",
                        severity="CRITICAL",
                        title="Illegal or implementation-reserved field number",
                        detail=f"Field `{msg.full_name}.{f.name}` uses tag #{f.number}, outside [1..536870911] or inside reserved range 19000..19999.",
                        remediation="Assign a valid tag number outside 19000..19999 (prefer 1..15 for hot fields).",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))

                # PROTO-002: Duplicate field number
                if f.number in seen_numbers:
                    prev = seen_numbers[f.number]
                    findings.append(ProtoFinding(
                        rule_id="PROTO-002",
                        severity="CRITICAL",
                        title="Duplicate field number inside message",
                        detail=f"Tag #{f.number} is assigned to both `{prev.name}` and `{f.name}` in `{msg.full_name}`.",
                        remediation="Assign a unique unused tag number and add retired tags to `reserved`.",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))
                else:
                    seen_numbers[f.number] = f

                # PROTO-003: Collision with reserved range or reserved name
                for r_start, r_end in msg.reserved_ranges:
                    if r_start <= f.number <= r_end:
                        findings.append(ProtoFinding(
                            rule_id="PROTO-003",
                            severity="CRITICAL",
                            title="Field number collides with reserved tombstone range",
                            detail=f"Field `{msg.full_name}.{f.name}` (#{f.number}) overlaps reserved range {r_start}..{r_end}.",
                            remediation="Never reuse tombstoned tags; allocate a brand-new field number.",
                            location=f"{filename}:{msg.full_name}.{f.name}",
                            line=f.line,
                        ))
                        break
                if f.name in msg.reserved_names:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-003",
                        severity="CRITICAL",
                        title="Field name collides with reserved tombstone name",
                        detail=f"Field `{msg.full_name}.{f.name}` reuses a reserved JSON/wire field name.",
                        remediation="Choose a distinct field name to avoid breaking JSON/TextFormat compatibility.",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))

                # PROTO-008: Illegal map key type
                if f.label == "map" and f.map_key_type not in VALID_MAP_KEY_TYPES:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-008",
                        severity="HIGH",
                        title="Illegal Protobuf map key type",
                        detail=f"Map `{msg.full_name}.{f.name}` uses key type `{f.map_key_type}`; Protobuf forbids float, double, bytes, enum, and message keys.",
                        remediation="Use an integral, bool, or string map key type, or model a repeated key-value entry message.",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))

                # PROTO-009: Non-canonical snake_case field name
                if not _SNAKE_CASE_RE.match(f.name):
                    findings.append(ProtoFinding(
                        rule_id="PROTO-009",
                        severity="MEDIUM",
                        title="Field naming drift (expected snake_case)",
                        detail=f"Field `{msg.full_name}.{f.name}` does not follow canonical `lower_snake_case` naming.",
                        remediation="Use `lower_snake_case` so generated Go/Java/Python/JSON bindings stay consistent.",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))

                # PROTO-011: Unbounded repeated/bytes/string on Request message without size/bounds guard
                is_request_msg = msg.name.endswith("Request") or msg.name in request_msg_names
                if is_request_msg and (f.label == "repeated" or f.field_type in ("bytes", "string")):
                    line_txt = raw_lines[f.line - 1] if 0 < f.line <= len(raw_lines) else ""
                    has_bound_opt = any(
                        any(k in opt_k.lower() for k in ("max", "limit", "validate", "buf.validate", "bound"))
                        for opt_k in f.options
                    )
                    has_bound_comment = bool(re.search(r"max[_-]?(len|bytes|items|size)\s*[:=]\s*\d+", line_txt, re.I))
                    is_id_or_token = f.name in _IDEMPOTENCY_FIELD_NAMES or f.name.endswith("_id") or f.name == "cursor"
                    if f.label == "repeated" or (f.field_type == "bytes" and not is_id_or_token):
                        if not has_bound_opt and not has_bound_comment:
                            findings.append(ProtoFinding(
                                rule_id="PROTO-011",
                                severity="HIGH",
                                title="Unbounded repeated/bytes payload on RPC Request message",
                                detail=f"Request field `{msg.full_name}.{f.name}` ({f.label} {f.field_type}) lacks explicit cardinality or byte-size bound.",
                                remediation="Annotate with `[(buf.validate.field).repeated.max_items = ...]` or `// max_items=100` / `// max_bytes=65536` guard.",
                                location=f"{filename}:{msg.full_name}.{f.name}",
                                line=f.line,
                            ))

                # PROTO-012: Deprecated field lacking sunset metadata OR hot primary ID placed on 2-byte tag (>15)
                if f.options.get("deprecated") == "true":
                    line_txt = raw_lines[f.line - 1] if 0 < f.line <= len(raw_lines) else ""
                    if "sunset" not in line_txt.lower() and "remove" not in line_txt.lower():
                        findings.append(ProtoFinding(
                            rule_id="PROTO-012",
                            severity="MEDIUM",
                            title="Deprecated field missing sunset/removal annotation",
                            detail=f"Field `{msg.full_name}.{f.name}` is marked `[deprecated = true]` without a documented sunset target.",
                            remediation="Add a `// sunset: YYYY-MM-DD` comment and schedule tombstoning via `reserved`.",
                            location=f"{filename}:{msg.full_name}.{f.name}",
                            line=f.line,
                        ))
                if f.name in _PRIMARY_ID_NAMES and f.number > 15:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-012",
                        severity="MEDIUM",
                        title="High-frequency primary identifier uses multi-byte tag (>15)",
                        detail=f"Primary identifier `{msg.full_name}.{f.name}` uses tag #{f.number} (>15), doubling tag overhead on every wire frame.",
                        remediation="Reserve tags 1..15 for high-frequency identifier and routing fields.",
                        location=f"{filename}:{msg.full_name}.{f.name}",
                        line=f.line,
                    ))

            # PROTO-010: oneof validation (disallowed repeated/map or single-branch degenerate oneof)
            for oo in msg.oneofs:
                if len(oo.fields) < 2:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-010",
                        severity="MEDIUM",
                        title="Degenerate oneof with fewer than 2 variants",
                        detail=f"Oneof `{msg.full_name}.{oo.name}` has {len(oo.fields)} branch(es); single-field oneof obscures presence intent.",
                        remediation="Use `optional` for single-field presence or define at least two mutually exclusive variants.",
                        location=f"{filename}:{msg.full_name}.{oo.name}",
                        line=oo.line,
                    ))
                for oof in oo.fields:
                    if oof.label in ("repeated", "map"):
                        findings.append(ProtoFinding(
                            rule_id="PROTO-010",
                            severity="MEDIUM",
                            title="Illegal repeated or map member inside oneof",
                            detail=f"Oneof member `{msg.full_name}.{oo.name}.{oof.name}` uses `{oof.label}`, prohibited by Protobuf spec.",
                            remediation="Wrap the repeated/map field in a dedicated nested message before placing it in a `oneof`.",
                            location=f"{filename}:{msg.full_name}.{oof.name}",
                            line=oof.line,
                        ))

        # Enum-level checks (PROTO-006, PROTO-007, PROTO-009)
        for en in pf.iter_all_enums():
            if not _PASCAL_CASE_RE.match(en.name):
                findings.append(ProtoFinding(
                    rule_id="PROTO-009",
                    severity="MEDIUM",
                    title="Enum naming drift (expected PascalCase)",
                    detail=f"Enum `{en.full_name}` violates PascalCase convention.",
                    remediation=f"Rename enum `{en.name}` to PascalCase.",
                    location=f"{filename}:{en.full_name}",
                    line=en.line,
                ))

            zero_vals = [v for v in en.values if v.number == 0]
            expected_prefix = _camel_to_upper_snake(en.name) + "_"
            if not zero_vals or not any(v.name.endswith("_UNSPECIFIED") or v.name == "UNSPECIFIED" for v in zero_vals):
                findings.append(ProtoFinding(
                    rule_id="PROTO-006",
                    severity="HIGH",
                    title="Enum missing zero-value *_UNSPECIFIED sentinel",
                    detail=f"Enum `{en.full_name}` lacks a `0` value ending with `_UNSPECIFIED` (proto3 default-value safety).",
                    remediation=f"Define `{expected_prefix}UNSPECIFIED = 0;` as the first enum value.",
                    location=f"{filename}:{en.full_name}",
                    line=en.line,
                ))

            # PROTO-007: Enum prefix drift or duplicate numeric value without allow_alias
            allow_alias = en.options.get("allow_alias") == "true"
            seen_enum_nums: Set[int] = set()
            for v in en.values:
                if not v.name.startswith(expected_prefix):
                    findings.append(ProtoFinding(
                        rule_id="PROTO-007",
                        severity="MEDIUM",
                        title="Enum value missing scoping prefix",
                        detail=f"Enum value `{en.full_name}.{v.name}` lacks prefix `{expected_prefix}`, risking C++ sibling namespace collisions.",
                        remediation=f"Rename `{v.name}` to `{expected_prefix}{v.name}`.",
                        location=f"{filename}:{en.full_name}.{v.name}",
                        line=v.line,
                    ))
                if v.number in seen_enum_nums and not allow_alias:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-007",
                        severity="MEDIUM",
                        title="Duplicate enum value without allow_alias = true",
                        detail=f"Enum `{en.full_name}` assigns value {v.number} more than once without `option allow_alias = true;`.",
                        remediation="Assign a unique enum integer or explicitly declare `option allow_alias = true;`.",
                        location=f"{filename}:{en.full_name}.{v.name}",
                        line=v.line,
                    ))
                seen_enum_nums.add(v.number)

        # gRPC Service Contract Checks (PROTO-017, PROTO-018, PROTO-019, PROTO-020)
        for svc in pf.services:
            svc_has_deadline = any(
                k in opt_k.lower() for opt_k in svc.options for k in ("deadline", "timeout")
            )
            for rpc in svc.rpcs:
                req_short = rpc.request_type.split(".")[-1]
                resp_short = rpc.response_type.split(".")[-1]
                expected_req = f"{rpc.name}Request"
                expected_resp = f"{rpc.name}Response"

                # PROTO-017: Dedicated Request/Response wrappers
                if (
                    req_short in ("Empty", "Struct", "Any")
                    or resp_short in ("Empty", "Struct", "Any")
                    or req_short != expected_req
                    or resp_short != expected_resp
                ):
                    findings.append(ProtoFinding(
                        rule_id="PROTO-017",
                        severity="HIGH",
                        title="gRPC RPC lacks dedicated Request/Response wrapper messages",
                        detail=f"RPC `{svc.name}.{rpc.name}({rpc.request_type}) -> ({rpc.response_type})` should use `{expected_req}` and `{expected_resp}` to allow non-breaking evolution.",
                        remediation=f"Wrap inputs/outputs in dedicated `{expected_req}` and `{expected_resp}` messages; never expose `google.protobuf.Empty`.",
                        location=f"{filename}:{svc.name}.{rpc.name}",
                        line=rpc.line,
                    ))

                # PROTO-018: Mutating RPC requires idempotency_key / request_id in Request message
                is_mutating = rpc.name.startswith(_MUTATING_RPC_PREFIXES)
                if is_mutating:
                    req_msg = pf.find_message(rpc.request_type)
                    if req_msg is not None:
                        req_fnames = {f.name for f in req_msg.all_fields()}
                        if not (req_fnames & _IDEMPOTENCY_FIELD_NAMES):
                            findings.append(ProtoFinding(
                                rule_id="PROTO-018",
                                severity="HIGH",
                                title="Mutating gRPC RPC missing idempotency key in Request",
                                detail=f"Mutating RPC `{svc.name}.{rpc.name}` request `{req_msg.name}` lacks an idempotency field ({sorted(_IDEMPOTENCY_FIELD_NAMES)}).",
                                remediation="Add `string idempotency_key = <tag>;` so HTTP/2 retries cannot cause duplicate state transitions.",
                                location=f"{filename}:{svc.name}.{rpc.name}",
                                line=rpc.line,
                            ))

                # PROTO-019: Explicit deadline/timeout policy option or annotation
                rpc_has_deadline = svc_has_deadline or any(
                    k in opt_k.lower() for opt_k in rpc.options for k in ("deadline", "timeout", "idempotency_level")
                )
                if not rpc_has_deadline:
                    line_txt = raw_lines[rpc.line - 1] if 0 < rpc.line <= len(raw_lines) else ""
                    if not re.search(r"(deadline|timeout)_?ms\s*[:=]\s*\d+", line_txt, re.I):
                        findings.append(ProtoFinding(
                            rule_id="PROTO-019",
                            severity="MEDIUM",
                            title="gRPC RPC missing explicit deadline/timeout SLA contract",
                            detail=f"RPC `{svc.name}.{rpc.name}` declares no deadline/timeout policy option or SLA annotation.",
                            remediation="Declare `option (sla.timeout_ms) = 2000;` (or service-level default) to prevent unbounded HTTP/2 streams.",
                            location=f"{filename}:{svc.name}.{rpc.name}",
                            line=rpc.line,
                        ))

                # PROTO-020: Streaming RPC flow-control / cursor / batch governance
                if rpc.client_streaming or rpc.server_streaming:
                    req_msg = pf.find_message(rpc.request_type)
                    resp_msg = pf.find_message(rpc.response_type)
                    combined_fields: Set[str] = set()
                    if req_msg:
                        combined_fields |= {f.name for f in req_msg.all_fields()}
                    if resp_msg:
                        combined_fields |= {f.name for f in resp_msg.all_fields()}
                    has_flow_opt = any(
                        k in opt_k.lower() for opt_k in rpc.options for k in ("max_rate", "flow_control", "max_inflight", "backpressure")
                    )
                    if not (combined_fields & _FLOW_CONTROL_FIELD_NAMES) and not has_flow_opt:
                        stream_kind = "bidirectional" if (rpc.client_streaming and rpc.server_streaming) else ("client" if rpc.client_streaming else "server")
                        findings.append(ProtoFinding(
                            rule_id="PROTO-020",
                            severity="HIGH",
                            title=f"{stream_kind.capitalize()}-streaming RPC missing backpressure/flow-control contract",
                            detail=f"Streaming RPC `{svc.name}.{rpc.name}` lacks flow-control fields (e.g., `cursor`, `max_batch_size`, `resume_token`, `credit`) or backpressure option.",
                            remediation="Add explicit cursor/credit/chunk_size fields and bound stream windowing to prevent OOM under slow consumers.",
                            location=f"{filename}:{svc.name}.{rpc.name}",
                            line=rpc.line,
                        ))

        return _finalize_proto_report(pf, findings)

    def diff_schemas(
        self,
        old_source: str,
        new_source: str,
        filename: str = "schema.proto",
    ) -> ProtoAuditReport:
        """
        Compare two revisions of a .proto schema and flag wire-breaking changes
        (PROTO-013, PROTO-014, PROTO-015, PROTO-016) alongside current-revision findings.
        """
        old_pf = parse_proto(old_source, filename=f"old:{filename}")
        new_pf = parse_proto(new_source, filename=filename)
        base_report = self.audit_schema(new_source, filename=filename)
        findings = list(base_report.findings)

        old_enums = {e.full_name for e in old_pf.iter_all_enums()} | {e.name for e in old_pf.iter_all_enums()}
        new_enums = {e.full_name for e in new_pf.iter_all_enums()} | {e.name for e in new_pf.iter_all_enums()}

        old_msgs = {m.full_name: m for m in old_pf.iter_all_messages()}
        new_msgs = {m.full_name: m for m in new_pf.iter_all_messages()}

        for full_name, old_msg in old_msgs.items():
            new_msg = new_msgs.get(full_name)
            if new_msg is None:
                continue

            old_by_num = {f.number: f for f in old_msg.all_fields()}
            new_by_num = {f.number: f for f in new_msg.all_fields()}

            for fnum, old_f in old_by_num.items():
                if fnum not in new_by_num:
                    # PROTO-014: Deleted field must be tombstoned via reserved
                    is_reserved_num = any(s <= fnum <= e for s, e in new_msg.reserved_ranges)
                    is_reserved_name = old_f.name in new_msg.reserved_names
                    if not is_reserved_num or not is_reserved_name:
                        findings.append(ProtoFinding(
                            rule_id="PROTO-014",
                            severity="CRITICAL",
                            title="Deleted field missing reserved tombstone",
                            detail=f"Removed field `{full_name}.{old_f.name}` (#{fnum}) is not protected by both `reserved {fnum};` and `reserved \"{old_f.name}\";`.",
                            remediation=f"Add `reserved {fnum}; reserved \"{old_f.name}\";` to `{new_msg.name}` so future authors cannot reuse the tag.",
                            location=f"{filename}:{full_name}",
                            line=new_msg.line,
                        ))
                    continue

                new_f = new_by_num[fnum]

                # PROTO-015: Reused field number with different semantic name
                if old_f.name != new_f.name:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-015",
                        severity="CRITICAL",
                        title="Field number reused with different field name",
                        detail=f"Tag #{fnum} in `{full_name}` changed name from `{old_f.name}` to `{new_f.name}` — breaks JSON serialization and indicates tag reuse.",
                        remediation="Retire the old tag with `reserved` and allocate a new tag number for the new field.",
                        location=f"{filename}:{full_name}.{new_f.name}",
                        line=new_f.line,
                    ))

                # PROTO-013: Wire-type or encoding incompatible type change
                old_wt = _wire_type_of_field(old_f, old_enums)
                new_wt = _wire_type_of_field(new_f, new_enums)
                if old_wt != new_wt or not are_types_wire_compatible(old_f.field_type, new_f.field_type, old_enums, new_enums):
                    findings.append(ProtoFinding(
                        rule_id="PROTO-013",
                        severity="CRITICAL",
                        title="Wire-incompatible field type change",
                        detail=(
                            f"Field `{full_name}.{new_f.name}` (#{fnum}) changed type from "
                            f"`{old_f.field_type}` ({WIRE_TYPE_NAMES[old_wt]}) to "
                            f"`{new_f.field_type}` ({WIRE_TYPE_NAMES[new_wt]}), causing silent corruption or decode failure."
                        ),
                        remediation="Keep the existing wire-compatible type or introduce a new field with a fresh tag number.",
                        location=f"{filename}:{full_name}.{new_f.name}",
                        line=new_f.line,
                    ))

                # PROTO-016: Breaking label / oneof membership transition
                old_in_oneof = old_f.oneof_name is not None
                new_in_oneof = new_f.oneof_name is not None
                label_break = False
                reason = ""
                if old_f.label == "map" or new_f.label == "map":
                    if old_f.label != new_f.label:
                        label_break = True
                        reason = f"changed label between `{old_f.label}` and `{new_f.label}`"
                elif (old_f.label == "repeated") != (new_f.label == "repeated"):
                    # In proto3, scalar numeric repeated defaults to packed (LEN), conflicting with singular VARINT/I32/I64
                    if old_f.field_type in PACKABLE_SCALAR_TYPES or new_f.field_type in PACKABLE_SCALAR_TYPES:
                        label_break = True
                        reason = f"changed packable field between `{old_f.label}` and `{new_f.label}` (packed LEN vs scalar)"
                    elif old_f.label == "repeated" and new_f.label != "repeated":
                        label_break = True
                        reason = "narrowed `repeated` field to singular (data loss on older senders)"
                elif old_in_oneof != new_in_oneof or old_f.oneof_name != new_f.oneof_name:
                    label_break = True
                    reason = f"moved field across oneof boundary ({old_f.oneof_name!r} -> {new_f.oneof_name!r})"

                if label_break:
                    findings.append(ProtoFinding(
                        rule_id="PROTO-016",
                        severity="HIGH",
                        title="Breaking cardinality or oneof membership transition",
                        detail=f"Field `{full_name}.{new_f.name}` (#{fnum}) {reason}.",
                        remediation="Preserve cardinality and oneof grouping across wire-compatible revisions.",
                        location=f"{filename}:{full_name}.{new_f.name}",
                        line=new_f.line,
                    ))

        return _finalize_proto_report(new_pf, findings)


def export_proto_sarif(report: ProtoAuditReport) -> Dict[str, Any]:
    lvl_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules: Dict[str, str] = {}
    results: List[Dict[str, Any]] = []
    for f in report.findings:
        rules[f.rule_id] = f.title
        results.append({
            "ruleId": f.rule_id,
            "level": lvl_map.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.detail} Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ProtobufWireAuditor",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": [{"id": rid, "shortDescription": {"text": t}} for rid, t in sorted(rules.items())],
                }
            },
            "results": results,
        }],
    }
