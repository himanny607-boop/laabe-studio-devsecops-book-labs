#!/usr/bin/env python3
"""
sbom_license_auditor.py — Zero-Dependency Deterministic SBOM Generator,
Open-Source License Compliance Engine, and Supply-Chain Drift Detector.

Pure Python 3.11+ standard library. Companion production codebase for:
"Zero-Dependency SBOM, Supply Chain & Container Hardening" (Laabe Studio).

Capabilities:
  1. Multi-ecosystem lockfile parsing:
       - Python: requirements.txt, pyproject.toml
       - Node.js: package-lock.json (v1, v2, v3)
       - Rust: Cargo.lock
  2. RFC-compliant Package URL (PURL) generation & SHA-256 inventory digests.
  3. Deterministic CycloneDX 1.5 JSON & SPDX 2.3 JSON SBOM emission.
  4. SPDX boolean expression parser (AND / OR / parentheses) & license policy
     gate (Permissive / Weak-Copyleft / Strong-Copyleft / Network-Copyleft /
     Proprietary / Unknown) with time-bounded policy exemptions.
  5. SBOM diff & dependency drift detection (additions, removals, version
     changes, silent license changes, and hash-tampering detection).
  6. CI exit-code gate CLI (0=pass, 2=policy block, 3=drift/integrity block).
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as _dt
import hashlib
import json
import os
import re
import sys
import tomllib
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

TOOL_NAME = "laabe-sbom-auditor"
TOOL_VERSION = "1.5.0"
TOOL_VENDOR = "Laabe Studio"
DEFAULT_DETERMINISTIC_TIMESTAMP = "1970-01-01T00:00:00Z"

# Namespace UUID (DNS-derived constant) for deterministic UUIDv5 BOM serials.
_SBOM_UUID_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

# Exit codes for CI/CD integration.
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_VIOLATION = 2
EXIT_DRIFT_INTEGRITY = 3


# ---------------------------------------------------------------------------
# License Taxonomy & Normalization
# ---------------------------------------------------------------------------

class LicenseCategory:
    PERMISSIVE = "PERMISSIVE"
    WEAK_COPYLEFT = "WEAK_COPYLEFT"
    STRONG_COPYLEFT = "STRONG_COPYLEFT"
    NETWORK_COPYLEFT = "NETWORK_COPYLEFT"
    PROPRIETARY = "PROPRIETARY"
    UNKNOWN = "UNKNOWN"


CATEGORY_SEVERITY_RANK: Dict[str, int] = {
    LicenseCategory.PERMISSIVE: 10,
    LicenseCategory.WEAK_COPYLEFT: 30,
    LicenseCategory.UNKNOWN: 50,
    LicenseCategory.STRONG_COPYLEFT: 70,
    LicenseCategory.NETWORK_COPYLEFT: 90,
    LicenseCategory.PROPRIETARY: 100,
}

# Canonical SPDX ID -> category
SPDX_CATEGORY_MAP: Dict[str, str] = {
    # Permissive
    "MIT": LicenseCategory.PERMISSIVE,
    "MIT-0": LicenseCategory.PERMISSIVE,
    "Apache-2.0": LicenseCategory.PERMISSIVE,
    "BSD-2-Clause": LicenseCategory.PERMISSIVE,
    "BSD-3-Clause": LicenseCategory.PERMISSIVE,
    "BSD-3-Clause-Clear": LicenseCategory.PERMISSIVE,
    "ISC": LicenseCategory.PERMISSIVE,
    "0BSD": LicenseCategory.PERMISSIVE,
    "Unlicense": LicenseCategory.PERMISSIVE,
    "CC0-1.0": LicenseCategory.PERMISSIVE,
    "Zlib": LicenseCategory.PERMISSIVE,
    "PSF-2.0": LicenseCategory.PERMISSIVE,
    "Python-2.0": LicenseCategory.PERMISSIVE,
    "BSL-1.0": LicenseCategory.PERMISSIVE,
    "BlueOak-1.0.0": LicenseCategory.PERMISSIVE,
    "WTFPL": LicenseCategory.PERMISSIVE,
    "Artistic-2.0": LicenseCategory.PERMISSIVE,
    "PostgreSQL": LicenseCategory.PERMISSIVE,
    "Unicode-DFS-2016": LicenseCategory.PERMISSIVE,
    "Unicode-3.0": LicenseCategory.PERMISSIVE,
    "NCSA": LicenseCategory.PERMISSIVE,
    "HPND": LicenseCategory.PERMISSIVE,
    "CC-BY-4.0": LicenseCategory.PERMISSIVE,
    # Weak Copyleft
    "MPL-2.0": LicenseCategory.WEAK_COPYLEFT,
    "MPL-1.1": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-2.0-only": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-2.0-or-later": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-2.1-only": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-2.1-or-later": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-3.0-only": LicenseCategory.WEAK_COPYLEFT,
    "LGPL-3.0-or-later": LicenseCategory.WEAK_COPYLEFT,
    "EPL-1.0": LicenseCategory.WEAK_COPYLEFT,
    "EPL-2.0": LicenseCategory.WEAK_COPYLEFT,
    "CDDL-1.0": LicenseCategory.WEAK_COPYLEFT,
    "CDDL-1.1": LicenseCategory.WEAK_COPYLEFT,
    "EUPL-1.2": LicenseCategory.WEAK_COPYLEFT,
    # Strong Copyleft
    "GPL-2.0-only": LicenseCategory.STRONG_COPYLEFT,
    "GPL-2.0-or-later": LicenseCategory.STRONG_COPYLEFT,
    "GPL-3.0-only": LicenseCategory.STRONG_COPYLEFT,
    "GPL-3.0-or-later": LicenseCategory.STRONG_COPYLEFT,
    "OSL-3.0": LicenseCategory.STRONG_COPYLEFT,
    "CC-BY-SA-4.0": LicenseCategory.STRONG_COPYLEFT,
    # Network Copyleft / Source-Available Restrictions
    "AGPL-3.0-only": LicenseCategory.NETWORK_COPYLEFT,
    "AGPL-3.0-or-later": LicenseCategory.NETWORK_COPYLEFT,
    "SSPL-1.0": LicenseCategory.NETWORK_COPYLEFT,
    "BUSL-1.1": LicenseCategory.NETWORK_COPYLEFT,
    "Elastic-2.0": LicenseCategory.NETWORK_COPYLEFT,
    "Server-Side-Public-License": LicenseCategory.NETWORK_COPYLEFT,
    # Proprietary / Commercial
    "Proprietary": LicenseCategory.PROPRIETARY,
    "Commercial": LicenseCategory.PROPRIETARY,
    "UNLICENSED": LicenseCategory.PROPRIETARY,
    "LicenseRef-Proprietary": LicenseCategory.PROPRIETARY,
    # Unknown
    "NOASSERTION": LicenseCategory.UNKNOWN,
    "NONE": LicenseCategory.UNKNOWN,
    "UNKNOWN": LicenseCategory.UNKNOWN,
}

# Common non-SPDX aliases mapped to canonical SPDX identifiers (lowercased keys).
LICENSE_ALIASES: Dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "expat": "MIT",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "isc": "ISC",
    "isc license": "ISC",
    "0bsd": "0BSD",
    "unlicense": "Unlicense",
    "cc0": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "public domain": "CC0-1.0",
    "zlib": "Zlib",
    "psf": "PSF-2.0",
    "psf-2.0": "PSF-2.0",
    "python-2.0": "Python-2.0",
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "lgpl-3.0+": "LGPL-3.0-or-later",
    "epl-1.0": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gplv2": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gplv3": "GPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "agpl-3.0+": "AGPL-3.0-or-later",
    "agplv3": "AGPL-3.0-only",
    "sspl-1.0": "SSPL-1.0",
    "busl-1.1": "BUSL-1.1",
    "bsl-1.1": "BUSL-1.1",
    "elastic-2.0": "Elastic-2.0",
    "proprietary": "Proprietary",
    "commercial": "Proprietary",
    "unlicensed": "UNLICENSED",
    "see license in license": "NOASSERTION",
    "noassertion": "NOASSERTION",
    "unknown": "NOASSERTION",
    "none": "NOASSERTION",
}

_CANONICAL_LOOKUP: Dict[str, str] = {k.lower(): k for k in SPDX_CATEGORY_MAP}


# ---------------------------------------------------------------------------
# Core Data Structures
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class ComponentRecord:
    """Normalized software component extracted from a lockfile or manifest."""

    ecosystem: str  # "pypi" | "npm" | "cargo"
    name: str
    version: str
    license_expr: str = "NOASSERTION"
    sha256: str = ""
    sha512: str = ""
    source_file: str = ""
    scope: str = "required"  # "required" | "optional" | "dev"
    dependencies: Tuple[str, ...] = ()
    download_url: str = ""

    @property
    def purl(self) -> str:
        return build_purl(self.ecosystem, self.name, self.version)

    @property
    def bom_ref(self) -> str:
        return self.purl

    @property
    def spdx_id(self) -> str:
        raw = f"{self.ecosystem}-{self.name}-{self.version}"
        cleaned = re.sub(r"[^A-Za-z0-9.-]", "-", raw)
        digest = hashlib.sha256(self.purl.encode("utf-8")).hexdigest()[:8]
        return f"SPDXRef-Pkg-{cleaned}-{digest}"

    def sort_key(self) -> Tuple[str, str, str]:
        return (self.ecosystem.lower(), self.name.lower(), self.version)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "license": self.license_expr,
            "sha256": self.sha256,
            "sha512": self.sha512,
            "source_file": self.source_file,
            "scope": self.scope,
            "dependencies": list(self.dependencies),
            "download_url": self.download_url,
        }


@dataclasses.dataclass(frozen=True)
class PolicyExemption:
    """Time-bounded, auditable license exemption for a component."""

    package: str  # Exact package name or PURL prefix (e.g., "pkg:pypi/chardet")
    allowed_license: str  # Canonical SPDX ID or "*" for any
    reason: str
    approved_by: str
    expires_on: str  # ISO-8601 date: YYYY-MM-DD

    def is_expired(self, as_of: Optional[_dt.date] = None) -> bool:
        ref = as_of or _dt.date.today()
        try:
            expiry = _dt.date.fromisoformat(self.expires_on)
        except ValueError:
            return True
        return ref > expiry

    def matches(self, comp: ComponentRecord) -> bool:
        target = self.package.strip().lower()
        if target.startswith("pkg:"):
            return comp.purl.lower().startswith(target)
        return comp.name.lower() == target


@dataclasses.dataclass(frozen=True)
class LicensePolicy:
    """Declarative open-source license compliance policy."""

    name: str
    deny_categories: Tuple[str, ...]
    warn_categories: Tuple[str, ...]
    allow_categories: Tuple[str, ...]
    exemptions: Tuple[PolicyExemption, ...] = ()
    ignore_dev_dependencies: bool = False

    @classmethod
    def preset(cls, name: str) -> "LicensePolicy":
        key = name.strip().lower()
        if key == "strict_commercial":
            return cls(
                name="strict_commercial",
                deny_categories=(
                    LicenseCategory.STRONG_COPYLEFT,
                    LicenseCategory.NETWORK_COPYLEFT,
                    LicenseCategory.PROPRIETARY,
                    LicenseCategory.UNKNOWN,
                ),
                warn_categories=(LicenseCategory.WEAK_COPYLEFT,),
                allow_categories=(LicenseCategory.PERMISSIVE,),
            )
        if key == "saas_network":
            return cls(
                name="saas_network",
                deny_categories=(
                    LicenseCategory.NETWORK_COPYLEFT,
                    LicenseCategory.PROPRIETARY,
                ),
                warn_categories=(
                    LicenseCategory.STRONG_COPYLEFT,
                    LicenseCategory.WEAK_COPYLEFT,
                    LicenseCategory.UNKNOWN,
                ),
                allow_categories=(LicenseCategory.PERMISSIVE,),
            )
        if key == "permissive_only":
            return cls(
                name="permissive_only",
                deny_categories=(
                    LicenseCategory.WEAK_COPYLEFT,
                    LicenseCategory.STRONG_COPYLEFT,
                    LicenseCategory.NETWORK_COPYLEFT,
                    LicenseCategory.PROPRIETARY,
                    LicenseCategory.UNKNOWN,
                ),
                warn_categories=(),
                allow_categories=(LicenseCategory.PERMISSIVE,),
            )
        if key == "audit_only":
            return cls(
                name="audit_only",
                deny_categories=(),
                warn_categories=(
                    LicenseCategory.WEAK_COPYLEFT,
                    LicenseCategory.STRONG_COPYLEFT,
                    LicenseCategory.NETWORK_COPYLEFT,
                    LicenseCategory.PROPRIETARY,
                    LicenseCategory.UNKNOWN,
                ),
                allow_categories=(LicenseCategory.PERMISSIVE,),
            )
        raise ValueError(f"Unknown license policy preset: {name!r}")

    @classmethod
    def from_json(cls, data: Dict[str, Any]) -> "LicensePolicy":
        base_name = str(data.get("preset", ""))
        if base_name:
            base = cls.preset(base_name)
            deny = tuple(data.get("deny_categories", base.deny_categories))
            warn = tuple(data.get("warn_categories", base.warn_categories))
            allow = tuple(data.get("allow_categories", base.allow_categories))
            policy_name = str(data.get("name", base.name))
        else:
            policy_name = str(data.get("name", "custom"))
            deny = tuple(data.get("deny_categories", ()))
            warn = tuple(data.get("warn_categories", ()))
            allow = tuple(data.get("allow_categories", (LicenseCategory.PERMISSIVE,)))

        exemptions = tuple(
            PolicyExemption(
                package=str(item["package"]),
                allowed_license=str(item.get("allowed_license", "*")),
                reason=str(item.get("reason", "")),
                approved_by=str(item.get("approved_by", "unknown")),
                expires_on=str(item.get("expires_on", "1970-01-01")),
            )
            for item in data.get("exemptions", [])
        )
        return cls(
            name=policy_name,
            deny_categories=deny,
            warn_categories=warn,
            allow_categories=allow,
            exemptions=exemptions,
            ignore_dev_dependencies=bool(data.get("ignore_dev_dependencies", False)),
        )


@dataclasses.dataclass(frozen=True)
class LicenseFinding:
    """Result of evaluating a single component against a LicensePolicy."""

    component_purl: str
    component_name: str
    component_version: str
    raw_license: str
    normalized_expression: str
    effective_category: str
    action: str  # "ALLOW" | "WARN" | "DENY" | "EXEMPT"
    reason: str
    exemption_expired: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class AuditReport:
    """Aggregated compliance gate result across all discovered components."""

    policy_name: str
    evaluated_at: str
    inventory_digest_sha256: str
    total_components: int
    allowed_count: int
    exempt_count: int
    warn_count: int
    denied_count: int
    expired_exemptions_count: int
    passed: bool
    findings: Tuple[LicenseFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_name": self.policy_name,
            "evaluated_at": self.evaluated_at,
            "inventory_digest_sha256": self.inventory_digest_sha256,
            "summary": {
                "total_components": self.total_components,
                "allowed": self.allowed_count,
                "exempt": self.exempt_count,
                "warnings": self.warn_count,
                "denied": self.denied_count,
                "expired_exemptions": self.expired_exemptions_count,
                "passed": self.passed,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclasses.dataclass(frozen=True)
class SbomDiffReport:
    """Structural diff between a baseline SBOM and a candidate SBOM."""

    baseline_digest: str
    candidate_digest: str
    added: Tuple[Dict[str, Any], ...]
    removed: Tuple[Dict[str, Any], ...]
    version_changes: Tuple[Dict[str, Any], ...]
    hash_changes: Tuple[Dict[str, Any], ...]
    license_changes: Tuple[Dict[str, Any], ...]
    has_integrity_alert: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_digest": self.baseline_digest,
            "candidate_digest": self.candidate_digest,
            "has_integrity_alert": self.has_integrity_alert,
            "summary": {
                "added": len(self.added),
                "removed": len(self.removed),
                "version_changes": len(self.version_changes),
                "hash_changes": len(self.hash_changes),
                "license_changes": len(self.license_changes),
            },
            "added": list(self.added),
            "removed": list(self.removed),
            "version_changes": list(self.version_changes),
            "hash_changes": list(self.hash_changes),
            "license_changes": list(self.license_changes),
        }


# ---------------------------------------------------------------------------
# PURL & Cryptographic Digest Utilities
# ---------------------------------------------------------------------------

def normalize_pypi_name(name: str) -> str:
    """PEP 503 package name normalization for PyPI."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """
    Construct a canonical Package URL (pkg:<type>/[<namespace>/]<name>@<version>).
    Handles PyPI PEP 503 normalization and scoped npm packages (@scope/name).
    """
    eco = ecosystem.strip().lower()
    ver = urllib.parse.quote(version.strip(), safe="+-.")
    raw_name = name.strip()

    if eco == "pypi":
        norm = normalize_pypi_name(raw_name)
        return f"pkg:pypi/{urllib.parse.quote(norm, safe='-')}@{ver}"

    if eco == "npm":
        if raw_name.startswith("@") and "/" in raw_name:
            namespace, pkg = raw_name.split("/", 1)
            ns_enc = urllib.parse.quote(namespace, safe="")
            pkg_enc = urllib.parse.quote(pkg, safe="-._")
            return f"pkg:npm/{ns_enc}/{pkg_enc}@{ver}"
        return f"pkg:npm/{urllib.parse.quote(raw_name, safe='-._')}@{ver}"

    if eco == "cargo":
        return f"pkg:cargo/{urllib.parse.quote(raw_name, safe='-._')}@{ver}"

    return f"pkg:{eco}/{urllib.parse.quote(raw_name, safe='-._')}@{ver}"


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a file in streaming chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def decode_sri_integrity(integrity: str) -> Tuple[str, str]:
    """
    Decode a Subresource Integrity (SRI) string such as 'sha512-...' or 'sha256-...'
    into (sha256_hex, sha512_hex).
    """
    sha256_hex = ""
    sha512_hex = ""
    if not integrity:
        return sha256_hex, sha512_hex
    for token in integrity.split():
        if "-" not in token:
            continue
        algo, b64_val = token.split("-", 1)
        algo_lower = algo.lower()
        try:
            raw_bytes = base64.b64decode(b64_val, validate=True)
        except Exception:
            continue
        hex_val = raw_bytes.hex()
        if algo_lower == "sha256":
            sha256_hex = hex_val
        elif algo_lower == "sha512":
            sha512_hex = hex_val
    return sha256_hex, sha512_hex


def compute_inventory_digest(components: Sequence[ComponentRecord]) -> str:
    """
    Produce a deterministic SHA-256 fingerprint over the sorted canonical
    representation of all components. Identical dependency graphs always yield
    the exact same digest across machines, OSes, and runs.
    """
    ordered = sorted(components, key=lambda c: c.sort_key())
    canonical_rows = [
        {
            "purl": c.purl,
            "license": normalize_license_expression(c.license_expr),
            "sha256": c.sha256,
            "sha512": c.sha512,
            "scope": c.scope,
        }
        for c in ordered
    ]
    payload = json.dumps(canonical_rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# SPDX Expression Normalization & Boolean Evaluator
# ---------------------------------------------------------------------------

_SPDX_TOKEN_RE = re.compile(
    r"\s*(\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+_-]+(?:\s+[A-Za-z0-9.+_,/-]+)*?)(?=\s*(?:\(|\)|\bAND\b|\bOR\b|\bWITH\b|$))"
)


def normalize_single_license(raw: str) -> str:
    """Normalize a single license token/alias into a canonical SPDX identifier."""
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned:
        return "NOASSERTION"
    lowered = re.sub(r"\s+", " ", cleaned).lower()
    if lowered in LICENSE_ALIASES:
        return LICENSE_ALIASES[lowered]
    if lowered in _CANONICAL_LOOKUP:
        return _CANONICAL_LOOKUP[lowered]
    # Handle '+' suffix for or-later conventions (e.g. GPL-3.0+)
    if lowered.endswith("+"):
        stem = lowered[:-1]
        candidate = f"{stem}-or-later"
        if candidate in _CANONICAL_LOOKUP:
            return _CANONICAL_LOOKUP[candidate]
    return cleaned


def _tokenize_spdx(expr: str) -> List[str]:
    """Tokenize an SPDX expression into parentheses, operators, and license atoms."""
    # Support common slash-style dual licenses like "MIT / Apache-2.0"
    prepped = re.sub(r"\s+/\s+", " OR ", expr.strip())
    # Split cleanly around parentheses and boolean keywords.
    parts = re.split(r"(\(|\)|\bAND\b|\bOR\b|\bWITH\b)", prepped)
    tokens: List[str] = []
    for part in parts:
        tok = part.strip()
        if not tok:
            continue
        tokens.append(tok)
    return tokens


def normalize_license_expression(expr: str) -> str:
    """Normalize an entire SPDX expression while preserving boolean structure."""
    if not expr or not expr.strip():
        return "NOASSERTION"
    raw = expr.strip()
    # Fast-path single alias without operators
    if not re.search(r"(\(|\)|\bAND\b|\bOR\b|\bWITH\b|\s/\s)", raw):
        return normalize_single_license(raw)

    tokens = _tokenize_spdx(raw)
    out: List[str] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("(", ")", "AND", "OR", "WITH"):
            out.append(tok)
        else:
            out.append(normalize_single_license(tok))
        idx += 1

    # Format cleanly without extra spaces inside parentheses
    joined = " ".join(out)
    joined = joined.replace("( ", "(").replace(" )", ")")
    return joined


def classify_single_license(spdx_id: str) -> str:
    """Map a normalized SPDX license identifier to its compliance category."""
    norm = normalize_single_license(spdx_id)
    if norm in SPDX_CATEGORY_MAP:
        return SPDX_CATEGORY_MAP[norm]
    if norm.startswith("LicenseRef-"):
        return LicenseCategory.PROPRIETARY if "proprietary" in norm.lower() else LicenseCategory.UNKNOWN
    return LicenseCategory.UNKNOWN


class _SpdxExprEvaluator:
    """
    Recursive-descent parser & evaluator for SPDX boolean license expressions.

    Precedence (per SPDX Specification Annex D):
      1. Parentheses: ( expr )
      2. WITH (license exception — inherits base license category)
      3. AND  (conjunction — recipient must satisfy BOTH -> max risk category)
      4. OR   (disjunction — recipient may choose EITHER -> min risk category)
    """

    def __init__(self, tokens: Sequence[str]) -> None:
        self._tokens = list(tokens)
        self._pos = 0

    def _peek(self) -> Optional[str]:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self) -> str:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def evaluate(self) -> str:
        if not self._tokens:
            return LicenseCategory.UNKNOWN
        result = self._parse_or()
        return result

    def _parse_or(self) -> str:
        left = self._parse_and()
        while self._peek() == "OR":
            self._consume()
            right = self._parse_and()
            # In dual licensing (A OR B), downstream selects the less restrictive option.
            if CATEGORY_SEVERITY_RANK[right] < CATEGORY_SEVERITY_RANK[left]:
                left = right
        return left

    def _parse_and(self) -> str:
        left = self._parse_with()
        while self._peek() == "AND":
            self._consume()
            right = self._parse_with()
            # In combined licensing (A AND B), downstream must obey the stricter obligation.
            if CATEGORY_SEVERITY_RANK[right] > CATEGORY_SEVERITY_RANK[left]:
                left = right
        return left

    def _parse_with(self) -> str:
        base = self._parse_primary()
        if self._peek() == "WITH":
            self._consume()
            if self._peek() is not None:
                self._consume()  # consume exception ID (e.g., Classpath-exception-2.0)
        return base

    def _parse_primary(self) -> str:
        tok = self._peek()
        if tok is None:
            return LicenseCategory.UNKNOWN
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() == ")":
                self._consume()
            return val
        self._consume()
        return classify_single_license(tok)


def evaluate_license_category(license_expr: str) -> Tuple[str, str]:
    """
    Normalize a raw license string and compute its effective compliance category.
    Returns (normalized_expression, effective_category).
    """
    normalized = normalize_license_expression(license_expr)
    if normalized in ("NOASSERTION", "NONE", ""):
        return "NOASSERTION", LicenseCategory.UNKNOWN
    tokens = _tokenize_spdx(normalized)
    category = _SpdxExprEvaluator(tokens).evaluate()
    return normalized, category


# ---------------------------------------------------------------------------
# Multi-Ecosystem Lockfile Parsers (Zero External Dependencies)
# ---------------------------------------------------------------------------

_REQ_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]+)\])?"
    r"\s*(?P<op>===|==|~=)?"
    r"\s*(?P<version>[A-Za-z0-9.*+!_-]+)?"
)
_REQ_HASH_RE = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})")
_REQ_LICENSE_HINT_RE = re.compile(r"#\s*license\s*:\s*(.+)$", re.IGNORECASE)


def parse_requirements_txt(path: Path) -> List[ComponentRecord]:
    """
    Parse pip requirements.txt (including line continuations, --hash=sha256:,
    and optional inline `# license: <SPDX>` annotations).
    """
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    logical_lines: List[str] = []
    buffer = ""
    for line in raw_lines:
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += stripped
        logical_lines.append(buffer.strip())
        buffer = ""
    if buffer.strip():
        logical_lines.append(buffer.strip())

    components: List[ComponentRecord] = []
    for entry in logical_lines:
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith(("-", "--")):
            continue

        license_expr = "NOASSERTION"
        lic_match = _REQ_LICENSE_HINT_RE.search(entry)
        if lic_match:
            license_expr = normalize_license_expression(lic_match.group(1))

        # Strip comments before parsing spec and hashes
        body = entry.split("#", 1)[0].strip()
        if not body:
            continue

        hashes = _REQ_HASH_RE.findall(body)
        sha256_val = hashes[0].lower() if hashes else ""
        spec_part = re.sub(r"--hash=\S+", "", body).split(";", 1)[0].strip()

        m = _REQ_LINE_RE.match(spec_part)
        if not m:
            continue
        name = normalize_pypi_name(m.group("name"))
        version = m.group("version") or "0.0.0"

        components.append(
            ComponentRecord(
                ecosystem="pypi",
                name=name,
                version=version,
                license_expr=license_expr,
                sha256=sha256_val,
                source_file=path.name,
                scope="required",
            )
        )
    return sorted(components, key=lambda c: c.sort_key())


_PEP508_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"\s*(?:(?P<op>===|==|~=|>=|<=|>|<)\s*(?P<version>[A-Za-z0-9.*+!_-]+))?"
)


def parse_pyproject_toml(path: Path) -> List[ComponentRecord]:
    """
    Parse PEP 621 `[project]` and Poetry `[tool.poetry]` dependencies from
    pyproject.toml using Python 3.11+ built-in `tomllib`.
    """
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    components: List[ComponentRecord] = []

    project = data.get("project", {})
    if isinstance(project, dict):
        for dep in project.get("dependencies", []):
            if not isinstance(dep, str):
                continue
            m = _PEP508_RE.match(dep.split(";", 1)[0])
            if not m:
                continue
            components.append(
                ComponentRecord(
                    ecosystem="pypi",
                    name=normalize_pypi_name(m.group("name")),
                    version=m.group("version") or "0.0.0",
                    license_expr="NOASSERTION",
                    source_file=path.name,
                    scope="required",
                )
            )
        opt_deps = project.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for group_name, group_items in opt_deps.items():
                scope = "dev" if group_name.lower() in ("dev", "test", "lint") else "optional"
                for dep in group_items:
                    if not isinstance(dep, str):
                        continue
                    m = _PEP508_RE.match(dep.split(";", 1)[0])
                    if not m:
                        continue
                    components.append(
                        ComponentRecord(
                            ecosystem="pypi",
                            name=normalize_pypi_name(m.group("name")),
                            version=m.group("version") or "0.0.0",
                            license_expr="NOASSERTION",
                            source_file=path.name,
                            scope=scope,
                        )
                    )

    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        for dep_name, spec in poetry.get("dependencies", {}).items():
            if dep_name.lower() == "python":
                continue
            ver = _extract_poetry_version(spec)
            components.append(
                ComponentRecord(
                    ecosystem="pypi",
                    name=normalize_pypi_name(dep_name),
                    version=ver,
                    license_expr="NOASSERTION",
                    source_file=path.name,
                    scope="required",
                )
            )

    return _deduplicate_components(components)


def _extract_poetry_version(spec: Any) -> str:
    raw = spec.get("version", "") if isinstance(spec, dict) else str(spec)
    cleaned = re.sub(r"^[\^~>=<!\s]+", "", raw.strip())
    cleaned = cleaned.split(",", 1)[0].strip()
    return cleaned or "0.0.0"


def parse_package_lock_json(path: Path) -> List[ComponentRecord]:
    """
    Parse npm package-lock.json (supports lockfileVersion 2/3 `packages` map
    and lockfileVersion 1 recursive `dependencies` tree).
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    components: List[ComponentRecord] = []

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if pkg_path == "" or not isinstance(meta, dict):
                continue
            if meta.get("link") is True:
                continue
            name = meta.get("name") or _extract_npm_name_from_path(pkg_path)
            version = str(meta.get("version", "")).strip()
            if not name or not version:
                continue

            raw_lic = meta.get("license", "NOASSERTION")
            if isinstance(raw_lic, dict):
                raw_lic = raw_lic.get("type", "NOASSERTION")
            license_expr = normalize_license_expression(str(raw_lic))

            sha256_hex, sha512_hex = decode_sri_integrity(str(meta.get("integrity", "")))
            scope = "dev" if meta.get("dev") else ("optional" if meta.get("optional") else "required")
            deps_map = meta.get("dependencies", {})
            dep_names = tuple(sorted(deps_map.keys())) if isinstance(deps_map, dict) else ()

            components.append(
                ComponentRecord(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    license_expr=license_expr,
                    sha256=sha256_hex,
                    sha512=sha512_hex,
                    source_file=path.name,
                    scope=scope,
                    dependencies=dep_names,
                    download_url=str(meta.get("resolved", "")),
                )
            )
    else:
        # Fallback for lockfileVersion 1
        _collect_npm_v1_deps(data.get("dependencies", {}), path.name, components)

    return _deduplicate_components(components)


def _extract_npm_name_from_path(pkg_path: str) -> str:
    marker = "node_modules/"
    if marker in pkg_path:
        return pkg_path.rsplit(marker, 1)[-1]
    return pkg_path


def _collect_npm_v1_deps(
    deps: Dict[str, Any], source_file: str, out: List[ComponentRecord]
) -> None:
    if not isinstance(deps, dict):
        return
    for name, meta in deps.items():
        if not isinstance(meta, dict):
            continue
        version = str(meta.get("version", "")).strip()
        if version:
            sha256_hex, sha512_hex = decode_sri_integrity(str(meta.get("integrity", "")))
            scope = "dev" if meta.get("dev") else "required"
            out.append(
                ComponentRecord(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    license_expr=normalize_license_expression(str(meta.get("license", "NOASSERTION"))),
                    sha256=sha256_hex,
                    sha512=sha512_hex,
                    source_file=source_file,
                    scope=scope,
                    download_url=str(meta.get("resolved", "")),
                )
            )
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            _collect_npm_v1_deps(nested, source_file, out)


def parse_cargo_lock(path: Path) -> List[ComponentRecord]:
    """Parse Rust Cargo.lock (v2/v3/v4) using Python 3.11+ `tomllib`."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    components: List[ComponentRecord] = []

    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        if not name or not version:
            continue
        checksum = str(pkg.get("checksum", "")).strip().lower()
        source = str(pkg.get("source", "")).strip()
        raw_deps = pkg.get("dependencies", [])
        dep_names = tuple(sorted(str(d).split()[0] for d in raw_deps)) if isinstance(raw_deps, list) else ()
        # Cargo.lock does not embed license metadata natively; allow optional sidecar field.
        lic = normalize_license_expression(str(pkg.get("license", "NOASSERTION")))

        components.append(
            ComponentRecord(
                ecosystem="cargo",
                name=name,
                version=version,
                license_expr=lic,
                sha256=checksum if len(checksum) == 64 else "",
                source_file=path.name,
                scope="required",
                dependencies=dep_names,
                download_url=source,
            )
        )
    return _deduplicate_components(components)


def _deduplicate_components(components: Iterable[ComponentRecord]) -> List[ComponentRecord]:
    """
    Deduplicate components by PURL deterministically, preferring records that
    carry cryptographic hashes and non-NOASSERTION license metadata.
    """
    merged: Dict[str, ComponentRecord] = {}
    for comp in components:
        key = comp.purl
        if key not in merged:
            merged[key] = comp
            continue
        prev = merged[key]
        best_lic = comp.license_expr if prev.license_expr == "NOASSERTION" and comp.license_expr != "NOASSERTION" else prev.license_expr
        best_sha256 = prev.sha256 or comp.sha256
        best_sha512 = prev.sha512 or comp.sha512
        best_url = prev.download_url or comp.download_url
        best_scope = "required" if "required" in (prev.scope, comp.scope) else prev.scope
        merged_deps = tuple(sorted(set(prev.dependencies) | set(comp.dependencies)))
        merged[key] = ComponentRecord(
            ecosystem=prev.ecosystem,
            name=prev.name,
            version=prev.version,
            license_expr=best_lic,
            sha256=best_sha256,
            sha512=best_sha512,
            source_file=prev.source_file,
            scope=best_scope,
            dependencies=merged_deps,
            download_url=best_url,
        )
    return sorted(merged.values(), key=lambda c: c.sort_key())


def parse_lockfile(path: Path) -> List[ComponentRecord]:
    """Dispatch lockfile parsing by filename."""
    fname = path.name.lower()
    if fname == "package-lock.json":
        return parse_package_lock_json(path)
    if fname == "cargo.lock":
        return parse_cargo_lock(path)
    if fname == "pyproject.toml":
        return parse_pyproject_toml(path)
    if fname.endswith(".txt") or "requirements" in fname:
        return parse_requirements_txt(path)
    raise ValueError(f"Unsupported lockfile format: {path.name}")


def scan_project_lockfiles(
    root: Path, license_overrides: Optional[Dict[str, str]] = None
) -> List[ComponentRecord]:
    """
    Discover supported lockfiles in a directory (non-recursive by default for
    deterministic release root auditing) and return a deduplicated component list.
    """
    supported = ("requirements.txt", "pyproject.toml", "package-lock.json", "Cargo.lock")
    discovered: List[ComponentRecord] = []
    if root.is_file():
        discovered.extend(parse_lockfile(root))
    else:
        for fname in supported:
            candidate = root / fname
            if candidate.is_file():
                discovered.extend(parse_lockfile(candidate))

    deduped = _deduplicate_components(discovered)
    if not license_overrides:
        return deduped

    overrides_lower = {k.lower(): normalize_license_expression(v) for k, v in license_overrides.items()}
    enriched: List[ComponentRecord] = []
    for comp in deduped:
        new_lic = overrides_lower.get(comp.purl.lower()) or overrides_lower.get(comp.name.lower())
        if new_lic:
            enriched.append(dataclasses.replace(comp, license_expr=new_lic))
        else:
            enriched.append(comp)
    return enriched


# ---------------------------------------------------------------------------
# Deterministic CycloneDX 1.5 & SPDX 2.3 SBOM Generators
# ---------------------------------------------------------------------------

def generate_cyclonedx_1_5(
    components: Sequence[ComponentRecord],
    project_name: str,
    project_version: str = "1.0.0",
    timestamp: str = DEFAULT_DETERMINISTIC_TIMESTAMP,
) -> Dict[str, Any]:
    """
    Generate a deterministic CycloneDX 1.5 JSON Software Bill of Materials.
    Serial number is derived via UUIDv5 from the canonical inventory digest.
    """
    ordered = sorted(components, key=lambda c: c.sort_key())
    inv_digest = compute_inventory_digest(ordered)
    serial_uuid = uuid.uuid5(_SBOM_UUID_NAMESPACE, f"{project_name}:{project_version}:{inv_digest}")
    root_ref = f"pkg:generic/{urllib.parse.quote(project_name, safe='-._')}@{urllib.parse.quote(project_version, safe='+-.')}"

    cdx_components: List[Dict[str, Any]] = []
    purl_by_eco_name: Dict[Tuple[str, str], str] = {}
    for comp in ordered:
        purl_by_eco_name[(comp.ecosystem, comp.name.lower())] = comp.bom_ref

    for comp in ordered:
        hashes: List[Dict[str, str]] = []
        if comp.sha256:
            hashes.append({"alg": "SHA-256", "content": comp.sha256})
        if comp.sha512:
            hashes.append({"alg": "SHA-512", "content": comp.sha512})

        norm_lic = normalize_license_expression(comp.license_expr)
        licenses_field: List[Dict[str, Any]] = []
        if norm_lic != "NOASSERTION":
            if any(op in norm_lic for op in (" AND ", " OR ", " WITH ", "(")):
                licenses_field.append({"expression": norm_lic})
            else:
                licenses_field.append({"license": {"id": norm_lic}})

        entry: Dict[str, Any] = {
            "type": "library",
            "bom-ref": comp.bom_ref,
            "name": comp.name,
            "version": comp.version,
            "scope": "optional" if comp.scope in ("dev", "optional") else "required",
            "purl": comp.purl,
        }
        if hashes:
            entry["hashes"] = hashes
        if licenses_field:
            entry["licenses"] = licenses_field
        entry["properties"] = [
            {"name": "laabe:ecosystem", "value": comp.ecosystem},
            {"name": "laabe:dependency_scope", "value": comp.scope},
            {"name": "laabe:source_file", "value": comp.source_file or "unknown"},
        ]
        cdx_components.append(entry)

    dep_graph: List[Dict[str, Any]] = [
        {"ref": root_ref, "dependsOn": [c.bom_ref for c in ordered]}
    ]
    for comp in ordered:
        resolved_deps = [
            purl_by_eco_name[(comp.ecosystem, d.lower())]
            for d in comp.dependencies
            if (comp.ecosystem, d.lower()) in purl_by_eco_name
        ]
        dep_graph.append({"ref": comp.bom_ref, "dependsOn": sorted(set(resolved_deps))})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": TOOL_VENDOR,
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": project_name,
                "version": project_version,
                "purl": root_ref,
            },
            "properties": [
                {"name": "laabe:inventory_sha256", "value": inv_digest},
                {"name": "laabe:component_count", "value": str(len(ordered))},
            ],
        },
        "components": cdx_components,
        "dependencies": dep_graph,
    }


def generate_spdx_2_3(
    components: Sequence[ComponentRecord],
    project_name: str,
    project_version: str = "1.0.0",
    timestamp: str = DEFAULT_DETERMINISTIC_TIMESTAMP,
) -> Dict[str, Any]:
    """
    Generate a deterministic SPDX 2.3 JSON Software Bill of Materials.
    """
    ordered = sorted(components, key=lambda c: c.sort_key())
    inv_digest = compute_inventory_digest(ordered)
    doc_ns = (
        f"https://spdx.laabe.local/spdxdocs/"
        f"{urllib.parse.quote(project_name, safe='-._')}-{urllib.parse.quote(project_version, safe='+-._')}-{inv_digest[:16]}"
    )

    spdx_packages: List[Dict[str, Any]] = []
    relationships: List[Dict[str, str]] = []
    spdx_id_by_eco_name: Dict[Tuple[str, str], str] = {}

    for comp in ordered:
        spdx_id_by_eco_name[(comp.ecosystem, comp.name.lower())] = comp.spdx_id

    for comp in ordered:
        checksums: List[Dict[str, str]] = []
        if comp.sha256:
            checksums.append({"algorithm": "SHA256", "checksumValue": comp.sha256})
        if comp.sha512:
            checksums.append({"algorithm": "SHA512", "checksumValue": comp.sha512})

        norm_lic = normalize_license_expression(comp.license_expr)
        pkg_obj: Dict[str, Any] = {
            "SPDXID": comp.spdx_id,
            "name": comp.name,
            "versionInfo": comp.version,
            "downloadLocation": comp.download_url or "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": norm_lic,
            "licenseDeclared": norm_lic,
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": comp.purl,
                }
            ],
        }
        if checksums:
            pkg_obj["checksums"] = checksums
        spdx_packages.append(pkg_obj)

        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": comp.spdx_id,
            }
        )
        for dep_name in comp.dependencies:
            target_id = spdx_id_by_eco_name.get((comp.ecosystem, dep_name.lower()))
            if target_id:
                relationships.append(
                    {
                        "spdxElementId": comp.spdx_id,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": target_id,
                    }
                )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name}-{project_version}",
        "documentNamespace": doc_ns,
        "creationInfo": {
            "created": timestamp,
            "creators": [
                f"Tool: {TOOL_NAME}-{TOOL_VERSION}",
                f"Organization: {TOOL_VENDOR}",
            ],
            "licenseListVersion": "3.22",
        },
        "packages": spdx_packages,
        "relationships": relationships,
    }


# ---------------------------------------------------------------------------
# License Compliance Policy Engine
# ---------------------------------------------------------------------------

def evaluate_license_policy(
    components: Sequence[ComponentRecord],
    policy: LicensePolicy,
    as_of: Optional[_dt.date] = None,
) -> AuditReport:
    """
    Evaluate all components against a declarative LicensePolicy, handling SPDX
    boolean expressions, category matrices, and time-bounded exemptions.
    """
    ordered = sorted(components, key=lambda c: c.sort_key())
    inv_digest = compute_inventory_digest(ordered)
    eval_date = as_of or _dt.date.today()

    findings: List[LicenseFinding] = []
    allowed_count = 0
    exempt_count = 0
    warn_count = 0
    denied_count = 0
    expired_exemptions_count = 0

    for comp in ordered:
        if policy.ignore_dev_dependencies and comp.scope == "dev":
            allowed_count += 1
            findings.append(
                LicenseFinding(
                    component_purl=comp.purl,
                    component_name=comp.name,
                    component_version=comp.version,
                    raw_license=comp.license_expr,
                    normalized_expression=normalize_license_expression(comp.license_expr),
                    effective_category=evaluate_license_category(comp.license_expr)[1],
                    action="ALLOW",
                    reason="Dev dependency skipped by policy configuration.",
                )
            )
            continue

        norm_expr, category = evaluate_license_category(comp.license_expr)

        # Check matching exemptions first
        matched_exemption: Optional[PolicyExemption] = None
        for ex in policy.exemptions:
            if ex.matches(comp):
                if ex.allowed_license == "*" or normalize_license_expression(ex.allowed_license) == norm_expr:
                    matched_exemption = ex
                    break

        if matched_exemption is not None:
            if not matched_exemption.is_expired(as_of=eval_date):
                exempt_count += 1
                findings.append(
                    LicenseFinding(
                        component_purl=comp.purl,
                        component_name=comp.name,
                        component_version=comp.version,
                        raw_license=comp.license_expr,
                        normalized_expression=norm_expr,
                        effective_category=category,
                        action="EXEMPT",
                        reason=(
                            f"Exempt until {matched_exemption.expires_on} "
                            f"(approved by {matched_exemption.approved_by}): {matched_exemption.reason}"
                        ),
                        exemption_expired=False,
                    )
                )
                continue
            else:
                expired_exemptions_count += 1
                denied_count += 1
                findings.append(
                    LicenseFinding(
                        component_purl=comp.purl,
                        component_name=comp.name,
                        component_version=comp.version,
                        raw_license=comp.license_expr,
                        normalized_expression=norm_expr,
                        effective_category=category,
                        action="DENY",
                        reason=(
                            f"Exemption EXPIRED on {matched_exemption.expires_on} "
                            f"(was approved by {matched_exemption.approved_by}); re-review required."
                        ),
                        exemption_expired=True,
                    )
                )
                continue

        if category in policy.deny_categories:
            denied_count += 1
            findings.append(
                LicenseFinding(
                    component_purl=comp.purl,
                    component_name=comp.name,
                    component_version=comp.version,
                    raw_license=comp.license_expr,
                    normalized_expression=norm_expr,
                    effective_category=category,
                    action="DENY",
                    reason=f"Category {category} is blocked by policy '{policy.name}'.",
                )
            )
        elif category in policy.warn_categories:
            warn_count += 1
            findings.append(
                LicenseFinding(
                    component_purl=comp.purl,
                    component_name=comp.name,
                    component_version=comp.version,
                    raw_license=comp.license_expr,
                    normalized_expression=norm_expr,
                    effective_category=category,
                    action="WARN",
                    reason=f"Category {category} triggers compliance review under policy '{policy.name}'.",
                )
            )
        else:
            allowed_count += 1
            findings.append(
                LicenseFinding(
                    component_purl=comp.purl,
                    component_name=comp.name,
                    component_version=comp.version,
                    raw_license=comp.license_expr,
                    normalized_expression=norm_expr,
                    effective_category=category,
                    action="ALLOW",
                    reason=f"Category {category} permitted by policy '{policy.name}'.",
                )
            )

    return AuditReport(
        policy_name=policy.name,
        evaluated_at=eval_date.isoformat(),
        inventory_digest_sha256=inv_digest,
        total_components=len(ordered),
        allowed_count=allowed_count,
        exempt_count=exempt_count,
        warn_count=warn_count,
        denied_count=denied_count,
        expired_exemptions_count=expired_exemptions_count,
        passed=(denied_count == 0),
        findings=tuple(findings),
    )


# ---------------------------------------------------------------------------
# SBOM Loading & Supply-Chain Drift Diff Engine
# ---------------------------------------------------------------------------

def load_components_from_cyclonedx(cdx_doc: Dict[str, Any]) -> List[ComponentRecord]:
    """Reconstruct normalized ComponentRecords from a CycloneDX 1.5 JSON dict."""
    records: List[ComponentRecord] = []
    for item in cdx_doc.get("components", []):
        if not isinstance(item, dict):
            continue
        purl = str(item.get("purl", ""))
        eco = "generic"
        if purl.startswith("pkg:") and "/" in purl:
            eco = purl.split(":", 1)[1].split("/", 1)[0]
        else:
            for prop in item.get("properties", []):
                if prop.get("name") == "laabe:ecosystem":
                    eco = str(prop.get("value", "generic"))

        sha256_val = ""
        sha512_val = ""
        for h in item.get("hashes", []):
            alg = str(h.get("alg", "")).upper()
            if alg == "SHA-256":
                sha256_val = str(h.get("content", "")).lower()
            elif alg == "SHA-512":
                sha512_val = str(h.get("content", "")).lower()

        lic_expr = "NOASSERTION"
        licenses_list = item.get("licenses", [])
        if licenses_list:
            first = licenses_list[0]
            if "expression" in first:
                lic_expr = str(first["expression"])
            elif isinstance(first.get("license"), dict):
                lic_expr = str(first["license"].get("id") or first["license"].get("name") or "NOASSERTION")

        records.append(
            ComponentRecord(
                ecosystem=eco,
                name=str(item.get("name", "")),
                version=str(item.get("version", "")),
                license_expr=normalize_license_expression(lic_expr),
                sha256=sha256_val,
                sha512=sha512_val,
                scope=str(item.get("scope", "required")),
            )
        )
    return _deduplicate_components(records)


def diff_component_inventories(
    baseline: Sequence[ComponentRecord], candidate: Sequence[ComponentRecord]
) -> SbomDiffReport:
    """
    Compare two component inventories and classify supply-chain drift:
      - added / removed packages
      - version upgrades or downgrades
      - hash_changes: CRITICAL integrity signal when SAME version changes digest
      - license_changes: silent relicensing detection (e.g., MIT -> SSPL-1.0)
    """
    base_digest = compute_inventory_digest(baseline)
    cand_digest = compute_inventory_digest(candidate)

    base_by_pkg: Dict[Tuple[str, str], ComponentRecord] = {
        (c.ecosystem.lower(), c.name.lower()): c for c in baseline
    }
    cand_by_pkg: Dict[Tuple[str, str], ComponentRecord] = {
        (c.ecosystem.lower(), c.name.lower()): c for c in candidate
    }

    added: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    version_changes: List[Dict[str, Any]] = []
    hash_changes: List[Dict[str, Any]] = []
    license_changes: List[Dict[str, Any]] = []

    all_keys = sorted(set(base_by_pkg.keys()) | set(cand_by_pkg.keys()))
    for key in all_keys:
        b = base_by_pkg.get(key)
        c = cand_by_pkg.get(key)
        if b is None and c is not None:
            added.append({"purl": c.purl, "license": c.license_expr, "sha256": c.sha256})
            continue
        if b is not None and c is None:
            removed.append({"purl": b.purl, "license": b.license_expr, "sha256": b.sha256})
            continue
        assert b is not None and c is not None

        if b.version != c.version:
            version_changes.append(
                {
                    "ecosystem": c.ecosystem,
                    "name": c.name,
                    "from_version": b.version,
                    "to_version": c.version,
                    "from_purl": b.purl,
                    "to_purl": c.purl,
                }
            )
        else:
            # Same version — check if cryptographic hash mutated!
            sha256_mutated = bool(b.sha256 and c.sha256 and b.sha256 != c.sha256)
            sha512_mutated = bool(b.sha512 and c.sha512 and b.sha512 != c.sha512)
            if sha256_mutated or sha512_mutated:
                hash_changes.append(
                    {
                        "purl": c.purl,
                        "severity": "CRITICAL",
                        "reason": "Artifact digest changed without version bump (possible supply-chain tampering).",
                        "from_sha256": b.sha256,
                        "to_sha256": c.sha256,
                        "from_sha512": b.sha512,
                        "to_sha512": c.sha512,
                    }
                )

        b_norm, b_cat = evaluate_license_category(b.license_expr)
        c_norm, c_cat = evaluate_license_category(c.license_expr)
        if b_norm != c_norm:
            risk_increased = CATEGORY_SEVERITY_RANK[c_cat] > CATEGORY_SEVERITY_RANK[b_cat]
            license_changes.append(
                {
                    "name": c.name,
                    "ecosystem": c.ecosystem,
                    "version": c.version,
                    "from_license": b_norm,
                    "to_license": c_norm,
                    "from_category": b_cat,
                    "to_category": c_cat,
                    "risk_escalated": risk_increased,
                }
            )

    has_integrity_alert = bool(hash_changes) or any(lc["risk_escalated"] for lc in license_changes)
    return SbomDiffReport(
        baseline_digest=base_digest,
        candidate_digest=cand_digest,
        added=tuple(added),
        removed=tuple(removed),
        version_changes=tuple(version_changes),
        hash_changes=tuple(hash_changes),
        license_changes=tuple(license_changes),
        has_integrity_alert=has_integrity_alert,
    )


# ---------------------------------------------------------------------------
# Command-Line Interface (Zero-Dependency CI Gate)
# ---------------------------------------------------------------------------

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom_license_auditor.py",
        description="Zero-Dependency Deterministic SBOM Generator & License Compliance Gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Subcommand: generate
    p_gen = sub.add_parser("generate", help="Generate CycloneDX 1.5 or SPDX 2.3 JSON SBOM.")
    p_gen.add_argument("target", type=Path, help="Project directory or lockfile path.")
    p_gen.add_argument("--format", choices=("cyclonedx", "spdx"), default="cyclonedx")
    p_gen.add_argument("--project-name", default="application")
    p_gen.add_argument("--project-version", default="1.0.0")
    p_gen.add_argument("--timestamp", default=DEFAULT_DETERMINISTIC_TIMESTAMP)
    p_gen.add_argument("--output", "-o", type=Path, default=None)

    # Subcommand: audit
    p_aud = sub.add_parser("audit", help="Audit dependencies against an open-source license policy.")
    p_aud.add_argument("target", type=Path, help="Project directory or lockfile path.")
    p_aud.add_argument("--policy", default="strict_commercial", help="Policy preset name or path to JSON policy file.")
    p_aud.add_argument("--as-of", default=None, help="ISO date YYYY-MM-DD for deterministic exemption expiry evaluation.")
    p_aud.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON report.")
    p_aud.add_argument("--fail-on-warn", action="store_true", help="Also fail CI gate on WARN findings.")

    # Subcommand: diff
    p_diff = sub.add_parser("diff", help="Diff two CycloneDX 1.5 JSON SBOM files for supply-chain drift.")
    p_diff.add_argument("baseline", type=Path, help="Baseline CycloneDX JSON file.")
    p_diff.add_argument("candidate", type=Path, help="Candidate CycloneDX JSON file.")
    p_diff.add_argument("--fail-on-drift", action="store_true", help="Return exit code 3 on any added/removed/version drift.")
    p_diff.add_argument("--json", dest="as_json", action="store_true")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            components = scan_project_lockfiles(args.target)
            if args.format == "cyclonedx":
                doc = generate_cyclonedx_1_5(
                    components, args.project_name, args.project_version, timestamp=args.timestamp
                )
            else:
                doc = generate_spdx_2_3(
                    components, args.project_name, args.project_version, timestamp=args.timestamp
                )
            rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
            return EXIT_OK

        if args.command == "audit":
            components = scan_project_lockfiles(args.target)
            policy_path = Path(args.policy)
            if policy_path.is_file():
                policy = LicensePolicy.from_json(json.loads(policy_path.read_text(encoding="utf-8")))
            else:
                policy = LicensePolicy.preset(args.policy)
            as_of_date = _dt.date.fromisoformat(args.as_of) if args.as_of else None
            report = evaluate_license_policy(components, policy, as_of=as_of_date)

            if args.as_json:
                sys.stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"[SBOM Audit] policy={report.policy_name} components={report.total_components} "
                    f"allow={report.allowed_count} exempt={report.exempt_count} "
                    f"warn={report.warn_count} deny={report.denied_count} "
                    f"digest={report.inventory_digest_sha256[:16]}\n"
                )
                for f in report.findings:
                    if f.action in ("DENY", "WARN", "EXEMPT"):
                        sys.stdout.write(
                            f"  [{f.action:6s}] {f.component_purl} ({f.normalized_expression} -> {f.effective_category}): {f.reason}\n"
                        )

            if not report.passed or (args.fail_on_warn and report.warn_count > 0):
                return EXIT_POLICY_VIOLATION
            return EXIT_OK

        if args.command == "diff":
            base_doc = json.loads(args.baseline.read_text(encoding="utf-8"))
            cand_doc = json.loads(args.candidate.read_text(encoding="utf-8"))
            diff = diff_component_inventories(
                load_components_from_cyclonedx(base_doc),
                load_components_from_cyclonedx(cand_doc),
            )
            if args.as_json:
                sys.stdout.write(json.dumps(diff.to_dict(), indent=2, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"[SBOM Diff] added={len(diff.added)} removed={len(diff.removed)} "
                    f"version_changes={len(diff.version_changes)} hash_changes={len(diff.hash_changes)} "
                    f"license_changes={len(diff.license_changes)} integrity_alert={diff.has_integrity_alert}\n"
                )
            if diff.has_integrity_alert:
                return EXIT_DRIFT_INTEGRITY
            if args.fail_on_drift and (diff.added or diff.removed or diff.version_changes):
                return EXIT_DRIFT_INTEGRITY
            return EXIT_OK

    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR

    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
