#!/usr/bin/env python3
"""Zero-Dependency SBOM (CycloneDX 1.4-1.6 & SPDX 2.3/3.0) Diff & Governance Auditor.

Companion reference implementation for Book121:
"Zero-Dependency SBOM (CycloneDX & SPDX) & Cloud IAM Least-Privilege Engineering Guide"
and LS-55 SBOMDiff Pro (https://laabe-studio.pages.dev/tools/).

Implements 20 deterministic rules (SBOM-001 through SBOM-020) using only the Python 3.11+
standard library.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import unquote


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

RULE_METADATA: dict[str, dict[str, str]] = {
    "SBOM-001": {
        "title": "Missing or Malformed Canonical PURL",
        "severity": "HIGH",
        "description": "Component lacks a valid Package URL (pkg:type/namespace/name@version).",
    },
    "SBOM-002": {
        "title": "Malformed or Missing CPE Identifier",
        "severity": "MEDIUM",
        "description": "Component declares an invalid CPE 2.2/2.3 string or omits a policy-required CPE.",
    },
    "SBOM-003": {
        "title": "Unpinned or Floating Component Version",
        "severity": "HIGH",
        "description": "Component uses an empty, floating, range, or mutable branch version specifier.",
    },
    "SBOM-004": {
        "title": "Missing Strong Cryptographic Digest (SHA-256/SHA-512)",
        "severity": "HIGH",
        "description": "Component does not include a SHA-256 or SHA-512 hash for integrity verification.",
    },
    "SBOM-005": {
        "title": "Weak Cryptographic Hash Algorithm Only",
        "severity": "MEDIUM",
        "description": "Component provides only deprecated MD5 or SHA-1 hashes without SHA-256/SHA-512.",
    },
    "SBOM-006": {
        "title": "Cryptographic Hash Drift Across Identical Version",
        "severity": "CRITICAL",
        "description": "Same component and version changed cryptographic digest between baseline and target SBOM.",
    },
    "SBOM-007": {
        "title": "Component Supplier or Author Mutation",
        "severity": "HIGH",
        "description": "Component supplier/publisher mutated between baseline and target SBOM.",
    },
    "SBOM-008": {
        "title": "Unexpected Component Version Downgrade",
        "severity": "MEDIUM",
        "description": "Component version moved backward compared to the approved baseline SBOM.",
    },
    "SBOM-009": {
        "title": "Potential Typosquatting Package Name",
        "severity": "CRITICAL",
        "description": "New component name is within Levenshtein edit distance 1-2 of a protected or baseline package.",
    },
    "SBOM-010": {
        "title": "Potential Dependency Confusion",
        "severity": "CRITICAL",
        "description": "Internal namespace/prefix package resolved from an external public registry or unapproved supplier.",
    },
    "SBOM-011": {
        "title": "Disallowed Copyleft License Contamination",
        "severity": "HIGH",
        "description": "SPDX license expression requires a restricted copyleft license with no compliant OR alternative.",
    },
    "SBOM-012": {
        "title": "Unknown, Missing, or Invalid SPDX License Expression",
        "severity": "MEDIUM",
        "description": "Component license is NONE, NOASSERTION, unrecognized, or syntactically invalid SPDX.",
    },
    "SBOM-013": {
        "title": "Missing NTIA Minimum Document Metadata",
        "severity": "MEDIUM",
        "description": "SBOM document omits required timestamp, author/tool, or primary root component identity.",
    },
    "SBOM-014": {
        "title": "Missing NTIA Minimum Component Supplier",
        "severity": "MEDIUM",
        "description": "Component omits supplier/organization attribution required by NTIA/CISA SBOM baselines.",
    },
    "SBOM-015": {
        "title": "Orphan Component in Dependency Graph",
        "severity": "MEDIUM",
        "description": "Component exists in inventory but is unreachable from the root component in dependency edges.",
    },
    "SBOM-016": {
        "title": "Cyclic Dependency Graph Detected",
        "severity": "MEDIUM",
        "description": "Directed cycle detected among component dependency relationships.",
    },
    "SBOM-017": {
        "title": "Unresolved Affected VEX Vulnerability",
        "severity": "HIGH",
        "description": "VEX/vulnerability record indicates an affected or under_investigation component without mitigation.",
    },
    "SBOM-018": {
        "title": "Unapproved New Component Introduction",
        "severity": "MEDIUM",
        "description": "Candidate SBOM introduces a component absent from the policy allowlist.",
    },
    "SBOM-019": {
        "title": "Duplicate Component Identity Declaration",
        "severity": "LOW",
        "description": "Multiple component entries share the same canonical identity within a single SBOM.",
    },
    "SBOM-020": {
        "title": "Unsupported or Incomplete SBOM Envelope",
        "severity": "MEDIUM",
        "description": "SBOM uses a deprecated spec version or omits canonical document namespace / serialNumber.",
    },
}

DEFAULT_COPYLEFT_LICENSES: frozenset[str] = frozenset(
    {
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "SSPL-1.0",
        "LGPL-3.0-only",
        "EUPL-1.2",
        "OSL-3.0",
        "CPAL-1.0",
    }
)

KNOWN_SPDX_LICENSES: frozenset[str] = frozenset(
    {
        "MIT",
        "MIT-0",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
        "Unlicense",
        "CC0-1.0",
        "CC-BY-4.0",
        "Zlib",
        "BSL-1.0",
        "0BSD",
        "Artistic-2.0",
        "EPL-2.0",
        "CDDL-1.0",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "SSPL-1.0",
        "EUPL-1.2",
        "OSL-3.0",
        "CPAL-1.0",
        "PSF-2.0",
        "Python-2.0",
        "PostgreSQL",
        "WTFPL",
    }
)

KNOWN_SPDX_EXCEPTIONS: frozenset[str] = frozenset(
    {
        "Classpath-exception-2.0",
        "GCC-exception-3.1",
        "LLVM-exception",
        "Autoconf-exception-3.0",
        "Bison-exception-2.2",
        "Font-exception-2.0",
        "Universal-FOSS-exception-1.0",
    }
)

STRONG_HASH_ALGS = {"SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2B-256", "BLAKE2B-512"}
WEAK_HASH_ALGS = {"MD5", "SHA-1"}

UNPINNED_VERSION_PATTERNS = (
    re.compile(r"^\s*$"),
    re.compile(r"^(latest|main|master|head|trunk|dev|nightly|canary|unstable|edge|\*)$", re.IGNORECASE),
    re.compile(r"^[\^~><=]"),
    re.compile(r"\*|\bx\b|\bX\b"),
    re.compile(r"\s+\|\|\s+"),
)

PURL_TYPE_RE = re.compile(r"^[a-z][a-z0-9.+-]*$")
PURL_QUALIFIER_KEY_RE = re.compile(r"^[a-zA-Z._-][a-zA-Z0-9._-]*$")
CPE_23_RE = re.compile(r"^cpe:2\.3:[aho\*\-](?::[^:\s]+){10}$")
CPE_22_RE = re.compile(r"^cpe:/[aho](?::[^:\s]*){1,6}$")


@dataclass(frozen=True)
class ParsedPURL:
    """Canonical representation of a Package URL (PURL)."""

    type: str
    namespace: str
    name: str
    version: str
    qualifiers: tuple[tuple[str, str], ...] = ()
    subpath: str = ""

    @property
    def canonical_name(self) -> str:
        if self.namespace:
            return f"{self.type}:{self.namespace}/{self.name}"
        return f"{self.type}:{self.name}"

    @property
    def canonical(self) -> str:
        base = f"pkg:{self.type}/"
        if self.namespace:
            base += f"{self.namespace}/"
        base += self.name
        if self.version:
            base += f"@{self.version}"
        if self.qualifiers:
            q_str = "&".join(f"{k}={v}" for k, v in sorted(self.qualifiers))
            base += f"?{q_str}"
        if self.subpath:
            base += f"#{self.subpath}"
        return base


def parse_purl(raw: str) -> ParsedPURL:
    """Parse and validate a PURL string per the purl-spec.

    Raises ValueError on malformed syntax.
    """
    if not isinstance(raw, str) or not raw.startswith("pkg:"):
        raise ValueError("PURL must start with 'pkg:'")
    body = raw[4:]
    if not body or body.startswith("/"):
        raise ValueError("PURL missing type")

    subpath = ""
    if "#" in body:
        body, raw_sub = body.split("#", 1)
        sub_parts = [p for p in raw_sub.strip("/").split("/") if p and p != "."]
        if any(p == ".." for p in sub_parts):
            raise ValueError("PURL subpath cannot contain '..'")
        subpath = "/".join(unquote(p) for p in sub_parts)

    qualifiers: list[tuple[str, str]] = []
    if "?" in body:
        body, raw_q = body.split("?", 1)
        for pair in raw_q.split("&"):
            if not pair:
                continue
            if "=" not in pair:
                raise ValueError(f"Malformed PURL qualifier: {pair}")
            k, v = pair.split("=", 1)
            k_low = k.lower()
            if not PURL_QUALIFIER_KEY_RE.match(k_low) or not v:
                raise ValueError(f"Invalid PURL qualifier key/value: {pair}")
            qualifiers.append((k_low, unquote(v)))

    version = ""
    if "@" in body:
        body, raw_ver = body.rsplit("@", 1)
        version = unquote(raw_ver)

    if "/" not in body:
        raise ValueError("PURL must contain 'type/name'")
    purl_type_raw, rest = body.split("/", 1)
    purl_type = purl_type_raw.lower()
    if not PURL_TYPE_RE.match(purl_type):
        raise ValueError(f"Invalid PURL type: {purl_type_raw}")

    rest = rest.strip("/")
    if not rest:
        raise ValueError("PURL missing package name")

    parts = [unquote(p) for p in rest.split("/") if p]
    if not parts:
        raise ValueError("PURL missing package name")
    name = parts[-1]
    namespace = "/".join(parts[:-1])

    # Ecosystem-specific canonicalization
    if purl_type in {"pypi", "npm", "golang", "cargo", "nuget", "gem"}:
        name = name.lower()
        if purl_type == "pypi":
            name = re.sub(r"[-_.]+", "-", name)
    if purl_type in {"github", "bitbucket", "golang"}:
        namespace = namespace.lower()

    if not name or any(ch.isspace() for ch in name):
        raise ValueError(f"Invalid PURL name: {name!r}")

    return ParsedPURL(
        type=purl_type,
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=tuple(sorted(qualifiers)),
        subpath=subpath,
    )


def validate_cpe(raw: str) -> bool:
    """Validate CPE 2.2 or CPE 2.3 formatted string."""
    if not isinstance(raw, str) or not raw.strip():
        return False
    return bool(CPE_23_RE.match(raw.strip()) or CPE_22_RE.match(raw.strip()))


def normalize_hash_alg(alg: str) -> str:
    """Canonicalize hash algorithm identifiers across CycloneDX and SPDX."""
    cleaned = alg.strip().upper().replace("_", "-")
    mapping = {
        "SHA256": "SHA-256",
        "SHA-256": "SHA-256",
        "SHA512": "SHA-512",
        "SHA-512": "SHA-512",
        "SHA384": "SHA-384",
        "SHA-384": "SHA-384",
        "SHA1": "SHA-1",
        "SHA-1": "SHA-1",
        "MD5": "MD5",
        "SHA3-256": "SHA3-256",
        "SHA3-512": "SHA3-512",
        "BLAKE2B-256": "BLAKE2B-256",
        "BLAKE2B-512": "BLAKE2B-512",
    }
    return mapping.get(cleaned, cleaned)


def levenshtein_distance(a: str, b: str, max_dist: int = 3) -> int:
    """Bounded Levenshtein edit distance in pure Python."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la < lb:
        a, b = b, a
        la, lb = lb, la
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * lb
        row_min = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            curr[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[lb]


def parse_version_tuple(version: str) -> tuple[int, ...] | None:
    """Extract numeric semantic version prefix for deterministic upgrade/downgrade checks."""
    cleaned = version.strip().lstrip("vV")
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?", cleaned)
    if not m:
        return None
    return tuple(int(g) if g is not None else 0 for g in m.groups())


def is_unpinned_version(version: str) -> bool:
    """Return True if a component version is empty, floating, or a range."""
    if not isinstance(version, str):
        return True
    v = version.strip()
    return any(pat.search(v) for pat in UNPINNED_VERSION_PATTERNS)


# ---------------------------------------------------------------------------
# Hand-Written Recursive-Descent SPDX License Expression Parser
# Grammar:
#   expr    := or_expr
#   or_expr := and_expr ('OR' and_expr)*
#   and_expr := primary ('AND' primary)*
#   primary := '(' expr ')' | LICENSE_ID ['+'] ['WITH' EXCEPTION_ID]
# ---------------------------------------------------------------------------

SPDX_TOKEN_RE = re.compile(
    r"\s*(?:(\()|(\))|(\bAND\b|\bOR\b|\bWITH\b)|([A-Za-z0-9.\-]+(?:\+)?))"
)


@dataclass(frozen=True)
class LicenseNode:
    kind: str  # "LIC", "AND", "OR"
    value: str = ""
    exception: str = ""
    left: LicenseNode | None = None
    right: LicenseNode | None = None


class SPDXExpressionError(ValueError):
    """Raised when an SPDX license expression has invalid syntax."""


def tokenize_spdx_expression(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos].isspace():
            pos += 1
            continue
        m = SPDX_TOKEN_RE.match(expr, pos)
        if not m:
            raise SPDXExpressionError(f"Unexpected character at index {pos}: {expr[pos:]!r}")
        if m.group(1):
            tokens.append(("LPAREN", "("))
        elif m.group(2):
            tokens.append(("RPAREN", ")"))
        elif m.group(3):
            tokens.append((m.group(3), m.group(3)))
        elif m.group(4):
            tokens.append(("ID", m.group(4)))
        pos = m.end()
    return tokens


class SPDXExpressionParser:
    """Recursive-descent parser for SPDX License Expressions."""

    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise SPDXExpressionError("Unexpected end of SPDX expression")
        if expected_kind and tok[0] != expected_kind:
            raise SPDXExpressionError(f"Expected {expected_kind}, found {tok[0]} ({tok[1]})")
        self.pos += 1
        return tok

    def parse(self) -> LicenseNode:
        if not self.tokens:
            raise SPDXExpressionError("Empty SPDX license expression")
        node = self.parse_or()
        if self.peek() is not None:
            raise SPDXExpressionError(f"Unexpected trailing token: {self.peek()}")
        return node

    def parse_or(self) -> LicenseNode:
        left = self.parse_and()
        while self.peek() and self.peek()[0] == "OR":  # type: ignore[index]
            self.consume("OR")
            right = self.parse_and()
            left = LicenseNode(kind="OR", left=left, right=right)
        return left

    def parse_and(self) -> LicenseNode:
        left = self.parse_primary()
        while self.peek() and self.peek()[0] == "AND":  # type: ignore[index]
            self.consume("AND")
            right = self.parse_primary()
            left = LicenseNode(kind="AND", left=left, right=right)
        return left

    def parse_primary(self) -> LicenseNode:
        tok = self.peek()
        if tok is None:
            raise SPDXExpressionError("Unexpected end of expression while parsing primary")
        if tok[0] == "LPAREN":
            self.consume("LPAREN")
            inner = self.parse_or()
            self.consume("RPAREN")
            return inner
        if tok[0] == "ID":
            _, lic_id = self.consume("ID")
            exc_id = ""
            if self.peek() and self.peek()[0] == "WITH":  # type: ignore[index]
                self.consume("WITH")
                _, exc_id = self.consume("ID")
            return LicenseNode(kind="LIC", value=lic_id, exception=exc_id)
        raise SPDXExpressionError(f"Unexpected token {tok}")


def parse_spdx_expression(expr: str) -> LicenseNode:
    tokens = tokenize_spdx_expression(expr)
    return SPDXExpressionParser(tokens).parse()


def collect_license_ids(node: LicenseNode) -> tuple[set[str], set[str]]:
    """Return (license_ids, exception_ids) referenced anywhere in the AST."""
    if node.kind == "LIC":
        base = node.value.rstrip("+")
        lics = {base}
        excs = {node.exception} if node.exception else set()
        return lics, excs
    l1, e1 = collect_license_ids(node.left)  # type: ignore[arg-type]
    l2, e2 = collect_license_ids(node.right)  # type: ignore[arg-type]
    return l1 | l2, e1 | e2


def evaluate_copyleft_contamination(
    node: LicenseNode, disallowed: set[str] | frozenset[str]
) -> bool:
    """Return True if EVERY valid choice in the SPDX expression requires a disallowed license.

    Example:
      - 'GPL-3.0-only OR MIT' -> False (MIT branch avoids copyleft)
      - 'GPL-3.0-only AND MIT' -> True (both licenses are mandatory)
      - 'GPL-3.0-only WITH Classpath-exception-2.0' -> False if exception mitigates, else checked
    """
    if node.kind == "LIC":
        base = node.value.rstrip("+")
        if base in disallowed:
            if node.exception == "Classpath-exception-2.0" and base.startswith("GPL-2.0"):
                return False
            return True
        return False
    if node.kind == "AND":
        return evaluate_copyleft_contamination(
            node.left, disallowed  # type: ignore[arg-type]
        ) or evaluate_copyleft_contamination(
            node.right, disallowed  # type: ignore[arg-type]
        )
    if node.kind == "OR":
        return evaluate_copyleft_contamination(
            node.left, disallowed  # type: ignore[arg-type]
        ) and evaluate_copyleft_contamination(
            node.right, disallowed  # type: ignore[arg-type]
        )
    return False


# ---------------------------------------------------------------------------
# Canonical SBOM Data Model & Normalizers (CycloneDX 1.4/1.5/1.6, SPDX 2.3/3.0)
# ---------------------------------------------------------------------------

@dataclass
class CanonicalComponent:
    bom_ref: str
    name: str
    version: str
    purl: str = ""
    cpe: str = ""
    supplier: str = ""
    author: str = ""
    hashes: dict[str, str] = field(default_factory=dict)
    license_expression: str = ""
    external_refs: list[str] = field(default_factory=list)
    parsed_purl: ParsedPURL | None = None
    purl_error: str = ""

    @property
    def identity_key(self) -> str:
        if self.parsed_purl:
            return self.parsed_purl.canonical_name
        return f"generic:{self.name.lower()}"

    @property
    def exact_key(self) -> str:
        if self.parsed_purl:
            return f"{self.parsed_purl.canonical_name}@{self.parsed_purl.version or self.version}"
        return f"generic:{self.name.lower()}@{self.version}"


@dataclass
class CanonicalVEX:
    vuln_id: str
    affects_refs: list[str]
    state: str  # affected, not_affected, fixed, under_investigation, unknown
    justification: str = ""
    severity: str = ""


@dataclass
class CanonicalSBOM:
    format_name: str  # "CycloneDX" or "SPDX"
    spec_version: str
    document_id: str
    timestamp: str
    authors: list[str]
    root_ref: str
    components: list[CanonicalComponent]
    dependencies: dict[str, list[str]]
    vex_records: list[CanonicalVEX] = field(default_factory=list)
    envelope_issues: list[str] = field(default_factory=list)


@dataclass
class SBOMFinding:
    rule_id: str
    severity: str
    title: str
    component: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_cdx_license(comp: dict[str, Any]) -> str:
    licenses = comp.get("licenses") or []
    if not isinstance(licenses, list) or not licenses:
        return ""
    parts: list[str] = []
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry and entry["expression"]:
            parts.append(str(entry["expression"]).strip())
        elif "license" in entry and isinstance(entry["license"], dict):
            lic_obj = entry["license"]
            if lic_obj.get("id"):
                parts.append(str(lic_obj["id"]).strip())
            elif lic_obj.get("name"):
                parts.append(str(lic_obj["name"]).strip())
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def _extract_cdx_hashes(comp: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in comp.get("hashes") or []:
        if isinstance(h, dict) and h.get("alg") and h.get("content"):
            out[normalize_hash_alg(str(h["alg"]))] = str(h["content"]).strip().lower()
    return out


def _flatten_cdx_components(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        flat.append(item)
        nested = item.get("components")
        if isinstance(nested, list) and nested:
            flat.extend(_flatten_cdx_components(nested))
    return flat


def normalize_cyclonedx(doc: dict[str, Any]) -> CanonicalSBOM:
    spec_version = str(doc.get("specVersion", "")).strip()
    serial = str(doc.get("serialNumber", "")).strip()
    envelope_issues: list[str] = []
    if spec_version not in {"1.4", "1.5", "1.6"}:
        envelope_issues.append(f"Unsupported or deprecated CycloneDX specVersion: {spec_version!r}")
    if not serial:
        envelope_issues.append("Missing CycloneDX serialNumber")

    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    timestamp = str(meta.get("timestamp", "")).strip()
    authors: list[str] = []
    for a in meta.get("authors") or []:
        if isinstance(a, dict) and a.get("name"):
            authors.append(str(a["name"]).strip())
    tools = meta.get("tools")
    if isinstance(tools, list):
        for t in tools:
            if isinstance(t, dict) and t.get("name"):
                authors.append(f"tool:{t['name']}")
    elif isinstance(tools, dict):
        for t in tools.get("components") or []:
            if isinstance(t, dict) and t.get("name"):
                authors.append(f"tool:{t['name']}")
        for t in tools.get("services") or []:
            if isinstance(t, dict) and t.get("name"):
                authors.append(f"service:{t['name']}")

    root_comp = meta.get("component") if isinstance(meta.get("component"), dict) else None
    root_ref = ""
    if root_comp:
        root_ref = str(root_comp.get("bom-ref") or root_comp.get("purl") or root_comp.get("name") or "")

    raw_comps = _flatten_cdx_components(doc.get("components") or [])
    components: list[CanonicalComponent] = []
    for idx, c in enumerate(raw_comps):
        name = str(c.get("name", "")).strip()
        version = str(c.get("version", "")).strip()
        purl = str(c.get("purl", "")).strip()
        cpe = str(c.get("cpe", "")).strip()
        bom_ref = str(c.get("bom-ref") or purl or f"{name}@{version}#{idx}")
        supplier_obj = c.get("supplier")
        supplier = ""
        if isinstance(supplier_obj, dict):
            supplier = str(supplier_obj.get("name", "")).strip()
        elif isinstance(supplier_obj, str):
            supplier = supplier_obj.strip()
        author = str(c.get("author") or c.get("publisher") or "").strip()
        ext_refs = [
            str(r.get("url", ""))
            for r in (c.get("externalReferences") or [])
            if isinstance(r, dict) and r.get("url")
        ]
        parsed_purl = None
        purl_error = ""
        if purl:
            try:
                parsed_purl = parse_purl(purl)
            except ValueError as exc:
                purl_error = str(exc)
        else:
            purl_error = "Missing PURL"

        components.append(
            CanonicalComponent(
                bom_ref=bom_ref,
                name=name,
                version=version,
                purl=purl,
                cpe=cpe,
                supplier=supplier,
                author=author,
                hashes=_extract_cdx_hashes(c),
                license_expression=_extract_cdx_license(c),
                external_refs=ext_refs,
                parsed_purl=parsed_purl,
                purl_error=purl_error,
            )
        )

    deps: dict[str, list[str]] = {}
    for d in doc.get("dependencies") or []:
        if isinstance(d, dict) and d.get("ref"):
            ref = str(d["ref"])
            depends_on = [str(x) for x in (d.get("dependsOn") or [])]
            deps[ref] = depends_on

    vex_records: list[CanonicalVEX] = []
    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        vid = str(v.get("id", "UNKNOWN-VULN"))
        analysis = v.get("analysis") if isinstance(v.get("analysis"), dict) else {}
        state = str(analysis.get("state") or "affected").strip().lower()
        justification = str(analysis.get("justification") or "").strip()
        affects = [
            str(a.get("ref", ""))
            for a in (v.get("affects") or [])
            if isinstance(a, dict) and a.get("ref")
        ]
        sev = ""
        ratings = v.get("ratings") or []
        if isinstance(ratings, list) and ratings and isinstance(ratings[0], dict):
            sev = str(ratings[0].get("severity", "")).upper()
        vex_records.append(
            CanonicalVEX(
                vuln_id=vid,
                affects_refs=affects,
                state=state,
                justification=justification,
                severity=sev,
            )
        )

    return CanonicalSBOM(
        format_name="CycloneDX",
        spec_version=spec_version,
        document_id=serial,
        timestamp=timestamp,
        authors=authors,
        root_ref=root_ref,
        components=components,
        dependencies=deps,
        vex_records=vex_records,
        envelope_issues=envelope_issues,
    )


def normalize_spdx_23(doc: dict[str, Any]) -> CanonicalSBOM:
    spec_version = str(doc.get("spdxVersion", "")).strip()
    doc_ns = str(doc.get("documentNamespace", "")).strip()
    envelope_issues: list[str] = []
    if not spec_version.startswith("SPDX-2.3"):
        envelope_issues.append(f"Deprecated or unsupported SPDX 2.x version: {spec_version!r}")
    if not doc_ns:
        envelope_issues.append("Missing SPDX documentNamespace")

    ci = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
    timestamp = str(ci.get("created", "")).strip()
    authors = [str(c).strip() for c in (ci.get("creators") or []) if str(c).strip()]

    root_ref = ""
    describes = doc.get("documentDescribes") or []
    if isinstance(describes, list) and describes:
        root_ref = str(describes[0])

    components: list[CanonicalComponent] = []
    for idx, pkg in enumerate(doc.get("packages") or []):
        if not isinstance(pkg, dict):
            continue
        spdx_id = str(pkg.get("SPDXID") or f"SPDXRef-Pkg-{idx}")
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("versionInfo", "")).strip()
        supplier = str(pkg.get("supplier", "")).strip()
        if supplier.upper() in {"NOASSERTION", "NONE"}:
            supplier = ""
        originator = str(pkg.get("originator", "")).strip()
        if originator.upper() in {"NOASSERTION", "NONE"}:
            originator = ""

        purl = ""
        cpe = ""
        ext_refs: list[str] = []
        for er in pkg.get("externalRefs") or []:
            if not isinstance(er, dict):
                continue
            rt = str(er.get("referenceType", "")).lower()
            loc = str(er.get("referenceLocator", "")).strip()
            if rt == "purl" and not purl:
                purl = loc
            elif rt in {"cpe23type", "cpe22type"} and not cpe:
                cpe = loc
            if loc:
                ext_refs.append(loc)

        hashes: dict[str, str] = {}
        for cs in pkg.get("checksums") or []:
            if isinstance(cs, dict) and cs.get("algorithm") and cs.get("checksumValue"):
                hashes[normalize_hash_alg(str(cs["algorithm"]))] = str(
                    cs["checksumValue"]
                ).strip().lower()

        lic = str(pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "").strip()
        parsed_purl = None
        purl_error = ""
        if purl:
            try:
                parsed_purl = parse_purl(purl)
            except ValueError as exc:
                purl_error = str(exc)
        else:
            purl_error = "Missing PURL"

        # Skip the synthetic root package only from component inventory if it is purely the described app
        components.append(
            CanonicalComponent(
                bom_ref=spdx_id,
                name=name,
                version=version,
                purl=purl,
                cpe=cpe,
                supplier=supplier,
                author=originator,
                hashes=hashes,
                license_expression=lic,
                external_refs=ext_refs,
                parsed_purl=parsed_purl,
                purl_error=purl_error,
            )
        )

    deps: dict[str, list[str]] = defaultdict(list)
    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        rtype = str(rel.get("relationshipType", "")).upper()
        src = str(rel.get("spdxElementId", ""))
        dst = str(rel.get("relatedSpdxElement", ""))
        if rtype == "DESCRIBES" and not root_ref and dst:
            root_ref = dst
        elif rtype in {"DEPENDS_ON", "CONTAINS", "RUNTIME_DEPENDENCY_OF"}:
            if rtype == "RUNTIME_DEPENDENCY_OF":
                deps[dst].append(src)
            else:
                deps[src].append(dst)

    vex_records: list[CanonicalVEX] = []
    for v in doc.get("vex") or doc.get("vulnerabilities") or []:
        if isinstance(v, dict):
            vex_records.append(
                CanonicalVEX(
                    vuln_id=str(v.get("id", "UNKNOWN-VULN")),
                    affects_refs=[str(r) for r in (v.get("affects") or [])],
                    state=str(v.get("status") or v.get("state") or "affected").lower(),
                    justification=str(v.get("justification", "")),
                    severity=str(v.get("severity", "")).upper(),
                )
            )

    return CanonicalSBOM(
        format_name="SPDX",
        spec_version=spec_version,
        document_id=doc_ns,
        timestamp=timestamp,
        authors=authors,
        root_ref=root_ref,
        components=components,
        dependencies=dict(deps),
        vex_records=vex_records,
        envelope_issues=envelope_issues,
    )


def normalize_spdx_30(doc: dict[str, Any]) -> CanonicalSBOM:
    elements = doc.get("@graph") or doc.get("elements") or []
    envelope_issues: list[str] = []
    spec_version = "SPDX-3.0"
    doc_id = ""
    timestamp = ""
    authors: list[str] = []
    root_ref = ""
    components: list[CanonicalComponent] = []
    deps: dict[str, list[str]] = defaultdict(list)
    vex_records: list[CanonicalVEX] = []

    for elem in elements:
        if not isinstance(elem, dict):
            continue
        etype = str(elem.get("type") or elem.get("@type") or "")
        if etype in {"SpdxDocument", "core:SpdxDocument"}:
            doc_id = str(elem.get("spdxId") or elem.get("@id") or "")
            roots = elem.get("rootElement") or []
            if isinstance(roots, list) and roots:
                root_ref = str(roots[0])
            elif isinstance(roots, str):
                root_ref = roots
        elif etype in {"CreationInfo", "core:CreationInfo"}:
            timestamp = str(elem.get("created", "")).strip()
            spec_version = f"SPDX-{elem.get('specVersion', '3.0.0')}"
            for cb in elem.get("createdBy") or []:
                authors.append(str(cb))
        elif etype in {"software_Package", "Package", "software:Package"}:
            sid = str(elem.get("spdxId") or elem.get("@id") or "")
            name = str(elem.get("name", "")).strip()
            version = str(elem.get("software_packageVersion") or elem.get("packageVersion") or "").strip()
            purl = str(elem.get("software_packageUrl") or elem.get("packageUrl") or "").strip()
            cpe = str(elem.get("cpe") or "").strip()
            supplier = str(elem.get("suppliedBy") or "").strip()
            lic = str(elem.get("declaredLicense") or elem.get("concludedLicense") or "").strip()
            hashes: dict[str, str] = {}
            for vi in elem.get("verifiedUsing") or []:
                if isinstance(vi, dict) and vi.get("algorithm") and vi.get("hashValue"):
                    hashes[normalize_hash_alg(str(vi["algorithm"]))] = str(vi["hashValue"]).lower()
            parsed_purl = None
            purl_error = ""
            if purl:
                try:
                    parsed_purl = parse_purl(purl)
                except ValueError as exc:
                    purl_error = str(exc)
            else:
                purl_error = "Missing PURL"
            components.append(
                CanonicalComponent(
                    bom_ref=sid,
                    name=name,
                    version=version,
                    purl=purl,
                    cpe=cpe,
                    supplier=supplier,
                    hashes=hashes,
                    license_expression=lic,
                    parsed_purl=parsed_purl,
                    purl_error=purl_error,
                )
            )
        elif etype in {"Relationship", "core:Relationship"}:
            rtype = str(elem.get("relationshipType", "")).lower()
            src = str(elem.get("from", ""))
            for dst in elem.get("to") or []:
                if rtype in {"dependson", "depends_on", "contains"}:
                    deps[src].append(str(dst))
        elif etype in {"security_VexAffectedVulnAssessmentRelationship", "VexAssessment"}:
            vex_records.append(
                CanonicalVEX(
                    vuln_id=str(elem.get("from", "UNKNOWN-VULN")),
                    affects_refs=[str(x) for x in (elem.get("to") or [])],
                    state=str(elem.get("status") or "affected").lower(),
                    justification=str(elem.get("justificationType") or ""),
                )
            )

    if not doc_id:
        envelope_issues.append("Missing SPDX 3.0 SpdxDocument spdxId")

    return CanonicalSBOM(
        format_name="SPDX",
        spec_version=spec_version,
        document_id=doc_id,
        timestamp=timestamp,
        authors=authors,
        root_ref=root_ref,
        components=components,
        dependencies=dict(deps),
        vex_records=vex_records,
        envelope_issues=envelope_issues,
    )


def load_and_normalize_sbom(doc: dict[str, Any]) -> CanonicalSBOM:
    """Auto-detect CycloneDX 1.4-1.6 or SPDX 2.3/3.0 JSON and normalize."""
    if not isinstance(doc, dict):
        raise ValueError("SBOM root must be a JSON object")
    if doc.get("bomFormat") == "CycloneDX" or "specVersion" in doc:
        return normalize_cyclonedx(doc)
    if "spdxVersion" in doc or "SPDXID" in doc:
        return normalize_spdx_23(doc)
    if "@graph" in doc or ("@context" in doc and "elements" in doc):
        return normalize_spdx_30(doc)
    raise ValueError("Unrecognized SBOM format (expected CycloneDX JSON or SPDX 2.3/3.0 JSON)")


# ---------------------------------------------------------------------------
# Graph Analysis Helpers (Orphan Detection & Cycle Detection)
# ---------------------------------------------------------------------------

def find_graph_orphans(sbom: CanonicalSBOM) -> list[str]:
    """Identify components not reachable from root_ref when a dependency graph is declared."""
    if not sbom.dependencies or not sbom.root_ref:
        return []
    visited: set[str] = {sbom.root_ref}
    q: deque[str] = deque([sbom.root_ref])
    while q:
        curr = q.popleft()
        for nxt in sbom.dependencies.get(curr, []):
            if nxt not in visited:
                visited.add(nxt)
                q.append(nxt)
    orphans: list[str] = []
    for comp in sbom.components:
        if comp.bom_ref == sbom.root_ref:
            continue
        if comp.bom_ref not in visited:
            orphans.append(comp.bom_ref)
    return sorted(orphans)


def find_graph_cycles(dependencies: dict[str, list[str]]) -> list[list[str]]:
    """Detect directed cycles using deterministic 3-color DFS."""
    WHITE, GRAY, BLACK = 0, 1, 2
    color: dict[str, int] = defaultdict(int)
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    nodes = sorted(set(dependencies.keys()) | {d for v in dependencies.values() for d in v})

    def dfs(u: str) -> None:
        color[u] = GRAY
        stack.append(u)
        for v in sorted(dependencies.get(u, [])):
            if color[v] == GRAY:
                idx = stack.index(v)
                cyc = stack[idx:] + [v]
                sig = tuple(sorted(set(cyc)))
                if sig not in seen_cycles:
                    seen_cycles.add(sig)
                    cycles.append(cyc)
            elif color[v] == WHITE:
                dfs(v)
        stack.pop()
        color[u] = BLACK

    for node in nodes:
        if color[node] == WHITE:
            dfs(node)
    return cycles


# ---------------------------------------------------------------------------
# Core SBOM Audit & Semantic Diff Engine (SBOM-001 through SBOM-020)
# ---------------------------------------------------------------------------

@dataclass
class SBOMAuditPolicy:
    require_cpe: bool = False
    strict_allowlist: bool = False
    allowlist_packages: list[str] = field(default_factory=list)
    protected_packages: list[str] = field(default_factory=list)
    internal_prefixes: list[str] = field(default_factory=list)
    internal_suppliers: list[str] = field(default_factory=list)
    disallowed_licenses: list[str] = field(default_factory=lambda: sorted(DEFAULT_COPYLEFT_LICENSES))
    typosquat_max_distance: int = 2

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "SBOMAuditPolicy":
        if not data:
            return cls()
        return cls(
            require_cpe=bool(data.get("require_cpe", False)),
            strict_allowlist=bool(data.get("strict_allowlist", False)),
            allowlist_packages=[str(x).lower() for x in data.get("allowlist_packages", [])],
            protected_packages=[str(x).lower() for x in data.get("protected_packages", [])],
            internal_prefixes=[str(x).lower() for x in data.get("internal_prefixes", [])],
            internal_suppliers=[str(x).lower() for x in data.get("internal_suppliers", [])],
            disallowed_licenses=list(
                data.get("disallowed_licenses", sorted(DEFAULT_COPYLEFT_LICENSES))
            ),
            typosquat_max_distance=int(data.get("typosquat_max_distance", 2)),
        )


def _make_finding(
    rule_id: str, component: str, message: str, evidence: dict[str, Any] | None = None
) -> SBOMFinding:
    meta = RULE_METADATA[rule_id]
    return SBOMFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        component=component,
        message=message,
        evidence=evidence or {},
    )


def audit_sbom(
    target: CanonicalSBOM,
    baseline: CanonicalSBOM | None = None,
    policy: SBOMAuditPolicy | None = None,
) -> dict[str, Any]:
    """Execute all 20 SBOM rules (SBOM-001..SBOM-020) and semantic baseline-vs-target diff."""
    pol = policy or SBOMAuditPolicy()
    disallowed_set = set(pol.disallowed_licenses)
    findings: list[SBOMFinding] = []

    # SBOM-020: Envelope & specVersion validation
    for issue in target.envelope_issues:
        findings.append(
            _make_finding("SBOM-020", "<document>", issue, {"spec_version": target.spec_version})
        )

    # SBOM-013: NTIA Minimum Document Metadata
    missing_meta: list[str] = []
    if not target.timestamp:
        missing_meta.append("timestamp")
    if not target.authors:
        missing_meta.append("authors/tools")
    if not target.root_ref:
        missing_meta.append("root_component")
    if missing_meta:
        findings.append(
            _make_finding(
                "SBOM-013",
                "<document>",
                f"Missing NTIA minimum document metadata: {', '.join(missing_meta)}",
                {"missing_fields": missing_meta},
            )
        )

    # Track duplicates (SBOM-019)
    seen_exact: dict[str, int] = defaultdict(int)

    for comp in target.components:
        if comp.bom_ref == target.root_ref and not comp.purl:
            # Root app descriptor in SPDX 2.3 may omit external PURL; still check below if not root
            continue
        comp_label = comp.purl or f"{comp.name}@{comp.version}" or comp.bom_ref
        seen_exact[comp.exact_key] += 1

        # SBOM-001: Missing or Malformed PURL
        if comp.purl_error:
            findings.append(
                _make_finding(
                    "SBOM-001",
                    comp_label,
                    f"Invalid or missing PURL: {comp.purl_error}",
                    {"purl": comp.purl},
                )
            )

        # SBOM-002: CPE validation
        if comp.cpe:
            if not validate_cpe(comp.cpe):
                findings.append(
                    _make_finding(
                        "SBOM-002",
                        comp_label,
                        f"Malformed CPE identifier: {comp.cpe}",
                        {"cpe": comp.cpe},
                    )
                )
        elif pol.require_cpe:
            findings.append(
                _make_finding(
                    "SBOM-002",
                    comp_label,
                    "Policy requires CPE identifier on all components, but CPE is missing",
                )
            )

        # SBOM-003: Unpinned version
        if is_unpinned_version(comp.version):
            findings.append(
                _make_finding(
                    "SBOM-003",
                    comp_label,
                    f"Component version {comp.version!r} is unpinned or floating",
                    {"version": comp.version},
                )
            )

        # SBOM-004 & SBOM-005: Cryptographic hashes
        algs = set(comp.hashes.keys())
        has_strong = bool(algs & STRONG_HASH_ALGS)
        has_weak = bool(algs & WEAK_HASH_ALGS)
        if not has_strong:
            if has_weak:
                findings.append(
                    _make_finding(
                        "SBOM-005",
                        comp_label,
                        f"Component uses only weak hash algorithms: {sorted(algs)}",
                        {"algorithms": sorted(algs)},
                    )
                )
            findings.append(
                _make_finding(
                    "SBOM-004",
                    comp_label,
                    "Component is missing a SHA-256 or SHA-512 integrity digest",
                    {"algorithms": sorted(algs)},
                )
            )

        # SBOM-011 & SBOM-012: SPDX License Expression AST & Copyleft governance
        lic_expr = comp.license_expression.strip()
        if not lic_expr or lic_expr.upper() in {"NONE", "NOASSERTION", "UNKNOWN"}:
            findings.append(
                _make_finding(
                    "SBOM-012",
                    comp_label,
                    f"Missing or unasserted license expression: {lic_expr or '<empty>'}",
                    {"license": lic_expr},
                )
            )
        else:
            try:
                ast = parse_spdx_expression(lic_expr)
                lic_ids, exc_ids = collect_license_ids(ast)
                unknown_lics = sorted(
                    l for l in lic_ids if l not in KNOWN_SPDX_LICENSES and not l.startswith("LicenseRef-")
                )
                unknown_excs = sorted(e for e in exc_ids if e not in KNOWN_SPDX_EXCEPTIONS)
                if unknown_lics or unknown_excs:
                    findings.append(
                        _make_finding(
                            "SBOM-012",
                            comp_label,
                            f"Unknown SPDX license/exception tokens: {unknown_lics + unknown_excs}",
                            {"license": lic_expr, "unknown": unknown_lics + unknown_excs},
                        )
                    )
                if evaluate_copyleft_contamination(ast, disallowed_set):
                    findings.append(
                        _make_finding(
                            "SBOM-011",
                            comp_label,
                            f"Disallowed copyleft license obligation in expression: {lic_expr}",
                            {"license": lic_expr, "licenses": sorted(lic_ids)},
                        )
                    )
            except SPDXExpressionError as exc:
                findings.append(
                    _make_finding(
                        "SBOM-012",
                        comp_label,
                        f"Invalid SPDX license expression syntax ({exc}): {lic_expr}",
                        {"license": lic_expr},
                    )
                )

        # SBOM-014: Missing NTIA Component Supplier
        if not comp.supplier:
            findings.append(
                _make_finding(
                    "SBOM-014",
                    comp_label,
                    "Component omits NTIA-required supplier metadata",
                )
            )

        # SBOM-010: Dependency confusion check (internal prefix on public registry / external supplier)
        pkg_name_low = (comp.parsed_purl.name if comp.parsed_purl else comp.name).lower()
        pkg_ns_low = (comp.parsed_purl.namespace if comp.parsed_purl else "").lower()
        qual_dict = dict(comp.parsed_purl.qualifiers) if comp.parsed_purl else {}
        repo_url = qual_dict.get("repository_url", "").lower()
        matches_internal_prefix = any(
            pkg_name_low.startswith(pref) or pkg_ns_low.startswith(pref)
            for pref in pol.internal_prefixes
        )
        if matches_internal_prefix:
            is_public_registry = (
                not repo_url
                or any(pub in repo_url for pub in ("pypi.org", "registry.npmjs.org", "repo1.maven.org", "crates.io"))
            )
            supplier_mismatch = (
                bool(pol.internal_suppliers)
                and comp.supplier.lower() not in pol.internal_suppliers
            )
            if is_public_registry or supplier_mismatch:
                findings.append(
                    _make_finding(
                        "SBOM-010",
                        comp_label,
                        "Internal-prefixed package resolved from public registry or unapproved supplier",
                        {
                            "package": pkg_name_low,
                            "namespace": pkg_ns_low,
                            "repository_url": repo_url or "<default-public>",
                            "supplier": comp.supplier,
                        },
                    )
                )

    # SBOM-019: Duplicate component identities
    for exact_key, count in sorted(seen_exact.items()):
        if count > 1:
            findings.append(
                _make_finding(
                    "SBOM-019",
                    exact_key,
                    f"Component identity declared {count} times in the same SBOM",
                    {"count": count},
                )
            )

    # SBOM-015: Dependency graph orphans
    for orphan_ref in find_graph_orphans(target):
        findings.append(
            _make_finding(
                "SBOM-015",
                orphan_ref,
                "Component is declared in inventory but unreachable from root in dependency graph",
                {"bom_ref": orphan_ref},
            )
        )

    # SBOM-016: Dependency graph cycles
    for cycle in find_graph_cycles(target.dependencies):
        findings.append(
            _make_finding(
                "SBOM-016",
                cycle[0],
                f"Cyclic dependency chain detected: {' -> '.join(cycle)}",
                {"cycle": cycle},
            )
        )

    # SBOM-017: Unresolved VEX vulnerabilities
    for vex in target.vex_records:
        if vex.state in {"affected", "under_investigation"}:
            comp_ref = ", ".join(vex.affects_refs) if vex.affects_refs else "<unspecified>"
            findings.append(
                _make_finding(
                    "SBOM-017",
                    comp_ref,
                    f"VEX record {vex.vuln_id} has unresolved status '{vex.state}'",
                    {
                        "vuln_id": vex.vuln_id,
                        "state": vex.state,
                        "severity": vex.severity,
                        "affects": vex.affects_refs,
                    },
                )
            )

    # Semantic Diff Engine (Baseline vs Target) + Typosquatting (SBOM-009) + Allowlist (SBOM-018)
    diff_summary: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "removed": [],
        "upgraded": [],
        "downgraded": [],
        "hash_drifted": [],
        "supplier_mutated": [],
    }

    baseline_by_id: dict[str, CanonicalComponent] = {}
    protected_catalog: set[tuple[str, str]] = set()
    for p in pol.protected_packages:
        if ":" in p:
            ptype, pname = p.split(":", 1)
            protected_catalog.add((ptype, pname))
        else:
            protected_catalog.add(("", p))

    if baseline is not None:
        for bcomp in baseline.components:
            baseline_by_id[bcomp.identity_key] = bcomp
            btype = bcomp.parsed_purl.type if bcomp.parsed_purl else ""
            bname = (bcomp.parsed_purl.name if bcomp.parsed_purl else bcomp.name).lower()
            protected_catalog.add((btype, bname))

    target_by_id: dict[str, CanonicalComponent] = {}
    for tcomp in target.components:
        if tcomp.bom_ref == target.root_ref and not tcomp.purl:
            continue
        target_by_id[tcomp.identity_key] = tcomp
        tlabel = tcomp.purl or f"{tcomp.name}@{tcomp.version}"

        # SBOM-018: Strict allowlist check
        if pol.strict_allowlist:
            allowed_keys = set(pol.allowlist_packages) | set(baseline_by_id.keys())
            tname_low = (tcomp.parsed_purl.name if tcomp.parsed_purl else tcomp.name).lower()
            if (
                tcomp.identity_key.lower() not in allowed_keys
                and tname_low not in allowed_keys
            ):
                findings.append(
                    _make_finding(
                        "SBOM-018",
                        tlabel,
                        f"Component {tcomp.identity_key} is not in the approved policy allowlist",
                        {"identity": tcomp.identity_key},
                    )
                )

        if baseline is not None and tcomp.identity_key in baseline_by_id:
            bcomp = baseline_by_id[tcomp.identity_key]
            # Compare versions
            if tcomp.version != bcomp.version:
                bv = parse_version_tuple(bcomp.version)
                tv = parse_version_tuple(tcomp.version)
                entry = {
                    "component": tcomp.identity_key,
                    "baseline_version": bcomp.version,
                    "target_version": tcomp.version,
                }
                if bv is not None and tv is not None and tv < bv:
                    diff_summary["downgraded"].append(entry)
                    findings.append(
                        _make_finding(
                            "SBOM-008",
                            tlabel,
                            f"Component downgraded from {bcomp.version} to {tcomp.version}",
                            entry,
                        )
                    )
                else:
                    diff_summary["upgraded"].append(entry)
            else:
                # Same version: check hash drift (SBOM-006)
                common_algs = sorted(set(bcomp.hashes.keys()) & set(tcomp.hashes.keys()))
                drifted = [
                    {
                        "algorithm": alg,
                        "baseline": bcomp.hashes[alg],
                        "target": tcomp.hashes[alg],
                    }
                    for alg in common_algs
                    if bcomp.hashes[alg] != tcomp.hashes[alg]
                ]
                if drifted:
                    diff_summary["hash_drifted"].append(
                        {"component": tcomp.exact_key, "drifts": drifted}
                    )
                    findings.append(
                        _make_finding(
                            "SBOM-006",
                            tlabel,
                            f"Cryptographic digest drifted for identical version {tcomp.version}",
                            {"drifts": drifted},
                        )
                    )

            # Supplier / Author mutation (SBOM-007)
            if (
                bcomp.supplier
                and tcomp.supplier
                and bcomp.supplier.lower() != tcomp.supplier.lower()
            ):
                mut = {
                    "component": tcomp.identity_key,
                    "baseline_supplier": bcomp.supplier,
                    "target_supplier": tcomp.supplier,
                }
                diff_summary["supplier_mutated"].append(mut)
                findings.append(
                    _make_finding(
                        "SBOM-007",
                        tlabel,
                        f"Component supplier mutated from {bcomp.supplier!r} to {tcomp.supplier!r}",
                        mut,
                    )
                )
        else:
            # New component (or single-SBOM audit): record addition and run typosquatting check (SBOM-009)
            if baseline is not None:
                diff_summary["added"].append(
                    {"component": tcomp.identity_key, "version": tcomp.version}
                )
            ttype = tcomp.parsed_purl.type if tcomp.parsed_purl else ""
            tname = (tcomp.parsed_purl.name if tcomp.parsed_purl else tcomp.name).lower()
            if len(tname) >= 4:
                for ptype, pname in sorted(protected_catalog):
                    if ptype and ttype and ptype != ttype:
                        continue
                    if tname == pname:
                        continue
                    dist = levenshtein_distance(tname, pname, max_dist=pol.typosquat_max_distance)
                    if 1 <= dist <= pol.typosquat_max_distance:
                        findings.append(
                            _make_finding(
                                "SBOM-009",
                                tlabel,
                                f"Package {tname!r} closely resembles protected package {pname!r} (edit distance {dist})",
                                {
                                    "candidate": tname,
                                    "protected": pname,
                                    "edit_distance": dist,
                                },
                            )
                        )
                        break

    if baseline is not None:
        for bkey, bcomp in sorted(baseline_by_id.items()):
            if bkey not in target_by_id:
                diff_summary["removed"].append(
                    {"component": bkey, "version": bcomp.version}
                )

    findings.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.component, f.message)
    )

    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "schema_version": "1.0.0",
        "engine": "sbom_diff_auditor",
        "target_metadata": {
            "format": target.format_name,
            "spec_version": target.spec_version,
            "document_id": target.document_id,
            "component_count": len(target.components),
        },
        "diff": diff_summary,
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
        },
        "findings": [f.to_dict() for f in findings],
    }


def _load_json(path: str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-Dependency SBOM (CycloneDX & SPDX) Diff & Governance Auditor"
    )
    parser.add_argument("--target", required=True, help="Path to target/candidate SBOM JSON")
    parser.add_argument("--baseline", default=None, help="Optional path to baseline SBOM JSON")
    parser.add_argument("--policy", default=None, help="Optional path to SBOM policy JSON")
    parser.add_argument(
        "--format",
        choices=("json", "summary"),
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="HIGH",
        help="Severity threshold that triggers exit code 1 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    try:
        target_sbom = load_and_normalize_sbom(_load_json(args.target))
        baseline_sbom = (
            load_and_normalize_sbom(_load_json(args.baseline)) if args.baseline else None
        )
        policy_obj = SBOMAuditPolicy.from_dict(
            _load_json(args.policy) if args.policy else None
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report = audit_sbom(target_sbom, baseline=baseline_sbom, policy=policy_obj)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        s = report["summary"]
        print(
            f"SBOM Audit Complete: {s['total_findings']} findings "
            f"(CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
            f"MEDIUM={s['by_severity']['MEDIUM']}, LOW={s['by_severity']['LOW']})"
        )
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} {f['component']}: {f['message']}")

    thresh = SEVERITY_ORDER[args.fail_on]
    violated = any(
        SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in report["findings"]
    )
    return 1 if violated else 0


if __name__ == "__main__":
    raise SystemExit(main())
