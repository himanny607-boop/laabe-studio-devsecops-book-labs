#!/usr/bin/env python3
"""
release_qa_engine.py — Zero-Dependency Automated QA & Zero-Defect Release Engine.

Companion reference implementation for:
  "Automated QA & Zero-Defect Release Engineering"
  Laabe Studio Local-First Engineering Series (QuanTong Master Inc. / Laabe Studio)

Requires: Python 3.10+ standard library only (zero third-party dependencies).
Run without bytecode pollution:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
import math
import os
import posixpath
import re
import stat
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence


# ---------------------------------------------------------------------------
# 1. Deterministic Exit Codes & Structured Gate Findings
# ---------------------------------------------------------------------------

class ReleaseExitCode(enum.IntEnum):
    """Deterministic POSIX exit code contract for CI and local pre-flight gates."""

    PASS = 0
    QA_GATE_FAILED = 1
    USAGE_OR_CONFIG_ERROR = 2
    SECURITY_POLICY_VIOLATION = 3
    INTEGRITY_OR_SYNC_MISMATCH = 4
    PACKAGING_SPEC_VIOLATION = 5


class Severity(str, enum.Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class GateFinding:
    """Single deterministic finding emitted by an automated release gate."""

    gate: str
    severity: Severity
    code: str
    message: str
    target: str = ""
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "severity": self.severity.value,
            "code": self.code,
            "message": self.message,
            "target": self.target,
            "details": dict(self.details),
        }


@dataclass
class GateReport:
    """Aggregated audit report across one or more release gates."""

    release_id: str
    generated_at_utc: str
    findings: list[GateFinding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return not any(
            f.severity in (Severity.ERROR, Severity.CRITICAL) for f in self.findings
        )

    def add(self, finding: GateFinding) -> None:
        self.findings.append(finding)

    def to_canonical_json(self) -> str:
        payload = {
            "release_id": self.release_id,
            "generated_at_utc": self.generated_at_utc,
            "passed": self.passed,
            "error_count": sum(
                1 for f in self.findings if f.severity in (Severity.ERROR, Severity.CRITICAL)
            ),
            "warning_count": sum(
                1 for f in self.findings if f.severity == Severity.WARNING
            ),
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
        }
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 2. Bytecode Hygiene & Hermetic Tree Audit (Chapter 4)
# ---------------------------------------------------------------------------

def audit_bytecode_hygiene(root: Path) -> list[GateFinding]:
    """Detect any .pyc, .pyo, or __pycache__ residue inside a release tree."""
    findings: list[GateFinding] = []
    root = Path(root).resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for d in dirnames:
            if d == "__pycache__":
                rel = os.path.relpath(os.path.join(dirpath, d), root)
                findings.append(
                    GateFinding(
                        gate="bytecode_hygiene",
                        severity=Severity.ERROR,
                        code="PYCACHE_DIR_PRESENT",
                        message="Bytecode cache directory detected in release tree.",
                        target=rel,
                    )
                )
        for fname in filenames:
            if fname.endswith((".pyc", ".pyo")):
                rel = os.path.relpath(os.path.join(dirpath, fname), root)
                findings.append(
                    GateFinding(
                        gate="bytecode_hygiene",
                        severity=Severity.ERROR,
                        code="BYTECODE_FILE_PRESENT",
                        message="Compiled Python bytecode artifact detected.",
                        target=rel,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# 3. Offline Security Gate: Secrets, Entropy, Host-Path Leaks, Forbidden Terms
#    & POSIX 0700 / 0600 Permissions (Chapter 3)
# ---------------------------------------------------------------------------

def shannon_entropy(token: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# Generic high-confidence secret signatures + workstation path patterns.
DEFAULT_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("GENERIC_API_TOKEN", re.compile(r"\bsk-(?:live|proj|test)-[A-Za-z0-9]{20,}\b")),
)

DEFAULT_HOST_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("POSIX_HOME_PATH", re.compile(r"(?<![A-Za-z0-9_])/(?:home|root)/[A-Za-z0-9._-]+/")),
    ("MACOS_HOST_PATH", re.compile(r"(?<![A-Za-z0-9_])/(?:U" r"sers|V" r"olumes)/[A-Za-z0-9._-]+/")),
    ("WIN_HOST_PATH", re.compile(r"\b[A-Za-z]:\\(?:U" r"sers|Workstation)\\[A-Za-z0-9._-]+\\")),
)

HIGH_ENTROPY_CANDIDATE_RE = re.compile(
    r"""(?:api[_-]?key|secret|token|password)\s*[:=]\s*['"]([A-Za-z0-9_\-/+=]{24,})['"]""",
    re.IGNORECASE,
)


def scan_text_security(
    text: str,
    target: str = "<memory>",
    *,
    forbidden_terms: Sequence[str] = (),
    extra_host_patterns: Sequence[re.Pattern[str]] = (),
    entropy_threshold: float = 4.2,
) -> list[GateFinding]:
    """Scan UTF-8 text offline for leaked secrets, host paths, and forbidden terms."""
    findings: list[GateFinding] = []

    for rule_name, pattern in DEFAULT_SECRET_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                GateFinding(
                    gate="offline_security",
                    severity=Severity.CRITICAL,
                    code=f"SECRET_{rule_name}",
                    message=f"Matched high-confidence secret pattern {rule_name}.",
                    target=target,
                    details={"offset": match.start()},
                )
            )

    for match in HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        candidate = match.group(1)
        entropy = shannon_entropy(candidate)
        if entropy >= entropy_threshold:
            findings.append(
                GateFinding(
                    gate="offline_security",
                    severity=Severity.ERROR,
                    code="HIGH_ENTROPY_SECRET",
                    message=f"High-entropy credential assignment detected ({entropy:.2f} bits/char).",
                    target=target,
                    details={"offset": match.start(), "entropy": round(entropy, 3)},
                )
            )

    for rule_name, pattern in DEFAULT_HOST_PATH_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                GateFinding(
                    gate="offline_security",
                    severity=Severity.ERROR,
                    code=f"HOST_PATH_{rule_name}",
                    message=f"Host workstation absolute path leak detected ({rule_name}).",
                    target=target,
                    details={"offset": match.start()},
                )
            )

    for idx, pattern in enumerate(extra_host_patterns):
        for match in pattern.finditer(text):
            findings.append(
                GateFinding(
                    gate="offline_security",
                    severity=Severity.ERROR,
                    code=f"CUSTOM_HOST_PATH_{idx}",
                    message="Custom forbidden host path pattern matched.",
                    target=target,
                    details={"offset": match.start()},
                )
            )

    lowered = text.lower()
    for term in forbidden_terms:
        if not term:
            continue
        pos = lowered.find(term.lower())
        if pos != -1:
            findings.append(
                GateFinding(
                    gate="offline_security",
                    severity=Severity.ERROR,
                    code="FORBIDDEN_TERM_DETECTED",
                    message=f"Forbidden compliance term detected: {term!r}.",
                    target=target,
                    details={"offset": pos},
                )
            )

    return findings


def audit_posix_permissions(
    root: Path,
    *,
    expected_dir_mode: int = 0o700,
    expected_file_mode: int = 0o600,
) -> list[GateFinding]:
    """Verify strict POSIX mode bits (default 0700 dirs, 0600 files) across a tree."""
    findings: list[GateFinding] = []
    root = Path(root).resolve()

    root_mode = stat.S_IMODE(os.lstat(root).st_mode)
    if root_mode != expected_dir_mode:
        findings.append(
            GateFinding(
                gate="posix_permissions",
                severity=Severity.ERROR,
                code="DIR_MODE_MISMATCH",
                message=(
                    f"Directory mode {oct(root_mode)} != expected {oct(expected_dir_mode)}."
                ),
                target=".",
            )
        )

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for d in dirnames:
            full = os.path.join(dirpath, d)
            st = os.lstat(full)
            rel = os.path.relpath(full, root)
            if stat.S_ISLNK(st.st_mode):
                findings.append(
                    GateFinding(
                        gate="posix_permissions",
                        severity=Severity.CRITICAL,
                        code="SYMLINK_IN_RELEASE_TREE",
                        message="Symbolic link is prohibited inside release artifact tree.",
                        target=rel,
                    )
                )
                continue
            mode = stat.S_IMODE(st.st_mode)
            if mode != expected_dir_mode:
                findings.append(
                    GateFinding(
                        gate="posix_permissions",
                        severity=Severity.ERROR,
                        code="DIR_MODE_MISMATCH",
                        message=f"Directory mode {oct(mode)} != expected {oct(expected_dir_mode)}.",
                        target=rel,
                    )
                )
        for f in filenames:
            full = os.path.join(dirpath, f)
            st = os.lstat(full)
            rel = os.path.relpath(full, root)
            if stat.S_ISLNK(st.st_mode):
                findings.append(
                    GateFinding(
                        gate="posix_permissions",
                        severity=Severity.CRITICAL,
                        code="SYMLINK_IN_RELEASE_TREE",
                        message="Symbolic link is prohibited inside release artifact tree.",
                        target=rel,
                    )
                )
                continue
            mode = stat.S_IMODE(st.st_mode)
            if mode != expected_file_mode:
                findings.append(
                    GateFinding(
                        gate="posix_permissions",
                        severity=Severity.ERROR,
                        code="FILE_MODE_MISMATCH",
                        message=f"File mode {oct(mode)} != expected {oct(expected_file_mode)}.",
                        target=rel,
                    )
                )
    return findings


def harden_posix_permissions(
    root: Path,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> int:
    """Apply strict POSIX permissions recursively; returns number of entries updated."""
    root = Path(root).resolve()
    updated = 0
    os.chmod(root, dir_mode)
    updated += 1
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            os.chmod(os.path.join(dirpath, d), dir_mode)
            updated += 1
        for f in filenames:
            os.chmod(os.path.join(dirpath, f), file_mode)
            updated += 1
    return updated


# ---------------------------------------------------------------------------
# 4. Dual-Track Storage Synchronization & SHA-256 Manifests (Chapter 5)
# ---------------------------------------------------------------------------

def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    """Stream-compute lowercase SHA-256 hex digest with constant memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def build_sha256_manifest(
    root: Path,
    *,
    ignore_names: frozenset[str] = frozenset({".DS_Store", "__pycache__"}),
) -> dict[str, dict[str, Any]]:
    """Build a deterministic sorted mapping of relative POSIX paths to size + SHA-256."""
    root = Path(root).resolve()
    manifest: dict[str, dict[str, Any]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore_names)
        for fname in sorted(filenames):
            if fname in ignore_names:
                continue
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            manifest[rel] = {
                "size": full.stat().st_size,
                "sha256": sha256_file(full),
            }
    return manifest


def verify_dual_track_sync(primary_root: Path, mirror_root: Path) -> list[GateFinding]:
    """Verify 100% byte-for-byte parity between primary archive and mirror directory."""
    findings: list[GateFinding] = []
    primary_manifest = build_sha256_manifest(primary_root)
    mirror_manifest = build_sha256_manifest(mirror_root)

    primary_keys = set(primary_manifest.keys())
    mirror_keys = set(mirror_manifest.keys())

    for missing in sorted(primary_keys - mirror_keys):
        findings.append(
            GateFinding(
                gate="dual_track_sync",
                severity=Severity.CRITICAL,
                code="MIRROR_FILE_MISSING",
                message="File present in primary archive is missing from mirror track.",
                target=missing,
            )
        )

    for extra in sorted(mirror_keys - primary_keys):
        findings.append(
            GateFinding(
                gate="dual_track_sync",
                severity=Severity.ERROR,
                code="MIRROR_UNEXPECTED_FILE",
                message="Unexpected stray file present in mirror track.",
                target=extra,
            )
        )

    for rel in sorted(primary_keys & mirror_keys):
        p_entry = primary_manifest[rel]
        m_entry = mirror_manifest[rel]
        if p_entry["sha256"] != m_entry["sha256"] or p_entry["size"] != m_entry["size"]:
            findings.append(
                GateFinding(
                    gate="dual_track_sync",
                    severity=Severity.CRITICAL,
                    code="DUAL_TRACK_HASH_MISMATCH",
                    message="Primary and mirror file SHA-256 digests diverge.",
                    target=rel,
                    details={
                        "primary_sha256": p_entry["sha256"],
                        "mirror_sha256": m_entry["sha256"],
                        "primary_size": p_entry["size"],
                        "mirror_size": m_entry["size"],
                    },
                )
            )
    return findings


# ---------------------------------------------------------------------------
# 5. Automated EPUB 3.0 Compliance Gate (Chapter 6)
# ---------------------------------------------------------------------------

def audit_epub_package(
    epub_path: Path,
    *,
    max_bytes: int = int(2.2 * 1024 * 1024),
    expected_lang: str = "en",
) -> list[GateFinding]:
    """Validate EPUB 3.0 container rules, CRC integrity, XML well-formedness, and size."""
    findings: list[GateFinding] = []
    epub_path = Path(epub_path)

    if not epub_path.is_file():
        return [
            GateFinding(
                gate="epub3_audit",
                severity=Severity.CRITICAL,
                code="EPUB_NOT_FOUND",
                message="EPUB artifact file does not exist.",
                target=epub_path.name,
            )
        ]

    size_bytes = epub_path.stat().st_size
    if size_bytes > max_bytes:
        findings.append(
            GateFinding(
                gate="epub3_audit",
                severity=Severity.ERROR,
                code="EPUB_SIZE_BUDGET_EXCEEDED",
                message=f"EPUB size {size_bytes} exceeds budget {max_bytes} bytes.",
                target=epub_path.name,
            )
        )

    try:
        zf = zipfile.ZipFile(epub_path, "r")
    except zipfile.BadZipFile as exc:
        return [
            GateFinding(
                gate="epub3_audit",
                severity=Severity.CRITICAL,
                code="EPUB_BAD_ZIP",
                message=f"EPUB is not a valid ZIP archive: {exc}",
                target=epub_path.name,
            )
        ]

    with zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_CRC_FAILURE",
                    message=f"Corrupted ZIP member detected by testzip(): {bad_member}.",
                    target=bad_member,
                )
            )

        infos = zf.infolist()
        if not infos:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_EMPTY_ARCHIVE",
                    message="EPUB archive contains no entries.",
                    target=epub_path.name,
                )
            )
            return findings

        first = infos[0]
        if first.filename != "mimetype":
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_MIMETYPE_NOT_FIRST",
                    message=f"First ZIP entry must be 'mimetype', found {first.filename!r}.",
                    target=first.filename,
                )
            )
        if first.compress_type != zipfile.ZIP_STORED:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_MIMETYPE_COMPRESSED",
                    message="EPUB 'mimetype' entry must use ZIP_STORED (uncompressed).",
                    target="mimetype",
                )
            )
        if first.filename == "mimetype":
            mime_bytes = zf.read("mimetype")
            if mime_bytes != b"application/epub+zip":
                findings.append(
                    GateFinding(
                        gate="epub3_audit",
                        severity=Severity.CRITICAL,
                        code="EPUB_MIMETYPE_PAYLOAD_INVALID",
                        message=f"Invalid mimetype payload: {mime_bytes!r}.",
                        target="mimetype",
                    )
                )

        names = set(zf.namelist())
        if "META-INF/container.xml" not in names:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_MISSING_CONTAINER_XML",
                    message="Missing META-INF/container.xml.",
                    target="META-INF/container.xml",
                )
            )
            return findings

        opf_path: str | None = None
        for info in infos:
            if info.filename.endswith((".xml", ".opf", ".ncx", ".xhtml", ".svg")):
                try:
                    raw = zf.read(info.filename)
                    root_el = ET.fromstring(raw)
                except ET.ParseError as exc:
                    findings.append(
                        GateFinding(
                            gate="epub3_audit",
                            severity=Severity.CRITICAL,
                            code="EPUB_XML_PARSE_ERROR",
                            message=f"Strict XML parser rejected member: {exc}",
                            target=info.filename,
                        )
                    )
                    continue

                if info.filename == "META-INF/container.xml":
                    for elem in root_el.iter():
                        if elem.tag.endswith("rootfile") and elem.attrib.get("full-path"):
                            opf_path = elem.attrib["full-path"]
                            break

        if not opf_path or opf_path not in names:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.CRITICAL,
                    code="EPUB_MISSING_OPF",
                    message=f"Declared OPF package document not found: {opf_path!r}.",
                    target=str(opf_path),
                )
            )
            return findings

        opf_root = ET.fromstring(zf.read(opf_path))
        opf_dir = posixpath.dirname(opf_path)

        # Verify dc:language matches expected language prefix
        langs = [
            (el.text or "").strip().lower()
            for el in opf_root.iter()
            if el.tag.endswith("language")
        ]
        if not any(lang == expected_lang or lang.startswith(f"{expected_lang}-") for lang in langs):
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.ERROR,
                    code="EPUB_LANGUAGE_MISMATCH",
                    message=f"Expected dc:language={expected_lang!r}, found {langs!r}.",
                    target=opf_path,
                )
            )

        # Verify all manifest hrefs exist and locate EPUB 3 nav document
        has_nav = False
        manifest_ids: set[str] = set()
        for el in opf_root.iter():
            if el.tag.endswith("item") and "href" in el.attrib:
                item_id = el.attrib.get("id", "")
                manifest_ids.add(item_id)
                props = el.attrib.get("properties", "").split()
                if "nav" in props:
                    has_nav = True
                href = el.attrib["href"]
                resolved = posixpath.normpath(
                    posixpath.join(opf_dir, href) if opf_dir else href
                )
                if resolved not in names:
                    findings.append(
                        GateFinding(
                            gate="epub3_audit",
                            severity=Severity.ERROR,
                            code="EPUB_DANGLING_MANIFEST_HREF",
                            message=f"OPF manifest item missing in archive: {resolved}.",
                            target=resolved,
                        )
                    )

        if not has_nav:
            findings.append(
                GateFinding(
                    gate="epub3_audit",
                    severity=Severity.ERROR,
                    code="EPUB_MISSING_NAV_DOCUMENT",
                    message="EPUB 3.0 manifest must declare an item with properties='nav'.",
                    target=opf_path,
                )
            )

        for el in opf_root.iter():
            if el.tag.endswith("itemref"):
                idref = el.attrib.get("idref", "")
                if idref not in manifest_ids:
                    findings.append(
                        GateFinding(
                            gate="epub3_audit",
                            severity=Severity.ERROR,
                            code="EPUB_SPINE_BROKEN_IDREF",
                            message=f"Spine references unknown manifest idref: {idref!r}.",
                            target=opf_path,
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# 6. Automated ZIP Packaging Security & Integrity Gate (Chapter 7)
# ---------------------------------------------------------------------------

def audit_delivery_zip(
    zip_path: Path,
    *,
    max_total_uncompressed: int = 250 * 1024 * 1024,
    max_compression_ratio: float = 100.0,
) -> list[GateFinding]:
    """Audit a delivery ZIP for CRC integrity, Zip-Slip, symlinks, and zip-bombs."""
    findings: list[GateFinding] = []
    zip_path = Path(zip_path)

    if not zip_path.is_file():
        return [
            GateFinding(
                gate="zip_audit",
                severity=Severity.CRITICAL,
                code="ZIP_NOT_FOUND",
                message="Delivery ZIP archive does not exist.",
                target=zip_path.name,
            )
        ]

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        return [
            GateFinding(
                gate="zip_audit",
                severity=Severity.CRITICAL,
                code="ZIP_CORRUPT_HEADER",
                message=f"Invalid ZIP archive: {exc}",
                target=zip_path.name,
            )
        ]

    with zf:
        bad = zf.testzip()
        if bad is not None:
            findings.append(
                GateFinding(
                    gate="zip_audit",
                    severity=Severity.CRITICAL,
                    code="ZIP_CRC_ERROR",
                    message=f"CRC verification failed for member {bad!r}.",
                    target=bad,
                )
            )

        total_uncompressed = 0
        for info in zf.infolist():
            name = info.filename

            # 1. Zip-Slip path traversal & absolute path detection
            normalized = posixpath.normpath(name.replace("\\", "/"))
            if (
                name.startswith(("/", "\\"))
                or normalized == ".."
                or normalized.startswith("../")
                or re.match(r"^[A-Za-z]:", name)
            ):
                findings.append(
                    GateFinding(
                        gate="zip_audit",
                        severity=Severity.CRITICAL,
                        code="ZIP_SLIP_TRAVERSAL",
                        message=f"Unsafe archive member path detected: {name!r}.",
                        target=name,
                    )
                )

            # 2. POSIX symlink detection via upper 16 bits of external_attr
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                findings.append(
                    GateFinding(
                        gate="zip_audit",
                        severity=Severity.CRITICAL,
                        code="ZIP_SYMLINK_ENTRY",
                        message="Symlink member is prohibited inside delivery ZIP.",
                        target=name,
                    )
                )

            # 3. Bytecode residue check inside archive
            if "/__pycache__/" in f"/{name}" or name.endswith((".pyc", ".pyo")):
                findings.append(
                    GateFinding(
                        gate="zip_audit",
                        severity=Severity.ERROR,
                        code="ZIP_BYTECODE_RESIDUE",
                        message="Compiled Python bytecode artifact packaged inside ZIP.",
                        target=name,
                    )
                )

            # 4. Decompression bomb heuristics (header + ratio guard)
            total_uncompressed += info.file_size
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > max_compression_ratio and info.file_size > 1024 * 1024:
                    findings.append(
                        GateFinding(
                            gate="zip_audit",
                            severity=Severity.CRITICAL,
                            code="ZIP_BOMB_RATIO",
                            message=(
                                f"Suspicious compression ratio {ratio:.1f}x on {name!r}."
                            ),
                            target=name,
                        )
                    )

        if total_uncompressed > max_total_uncompressed:
            findings.append(
                GateFinding(
                    gate="zip_audit",
                    severity=Severity.CRITICAL,
                    code="ZIP_UNCOMPRESSED_BUDGET_EXCEEDED",
                    message=(
                        f"Total uncompressed bytes ({total_uncompressed}) exceeds "
                        f"limit ({max_total_uncompressed})."
                    ),
                    target=zip_path.name,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 7. Zero-Dependency JSON Schema & AI-Output Regression Contract (Chapter 8)
# ---------------------------------------------------------------------------

_TYPE_MAP: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
    "null": (type(None),),
}


def validate_json_contract(
    payload: Any,
    schema: Mapping[str, Any],
    *,
    path: str = "$",
) -> list[GateFinding]:
    """Validate structured AI or API JSON output against a strict stdlib contract."""
    findings: list[GateFinding] = []

    expected_type = schema.get("type")
    if expected_type:
        py_types = _TYPE_MAP.get(expected_type)
        if py_types is None:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="UNKNOWN_SCHEMA_TYPE",
                    message=f"Unsupported schema type {expected_type!r}.",
                    target=path,
                )
            )
            return findings

        # In Python bool is a subclass of int; reject booleans when integer/number is required.
        type_ok = isinstance(payload, py_types)
        if expected_type in ("integer", "number") and isinstance(payload, bool):
            type_ok = False
        if not type_ok:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="TYPE_MISMATCH",
                    message=(
                        f"Expected {expected_type}, got {type(payload).__name__}."
                    ),
                    target=path,
                )
            )
            return findings

    if "enum" in schema and payload not in schema["enum"]:
        findings.append(
            GateFinding(
                gate="json_contract",
                severity=Severity.ERROR,
                code="ENUM_VIOLATION",
                message=f"Value {payload!r} is not in allowed enum {schema['enum']!r}.",
                target=path,
            )
        )

    if isinstance(payload, str):
        min_len = schema.get("minLength")
        if min_len is not None and len(payload) < min_len:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="STRING_TOO_SHORT",
                    message=f"String length {len(payload)} < minLength {min_len}.",
                    target=path,
                )
            )
        pattern = schema.get("pattern")
        if pattern and not re.search(pattern, payload):
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="PATTERN_MISMATCH",
                    message=f"String did not match required regex {pattern!r}.",
                    target=path,
                )
            )

    if isinstance(payload, (int, float)) and not isinstance(payload, bool):
        if "minimum" in schema and payload < schema["minimum"]:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="NUMBER_BELOW_MINIMUM",
                    message=f"Value {payload} < minimum {schema['minimum']}.",
                    target=path,
                )
            )
        if "maximum" in schema and payload > schema["maximum"]:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="NUMBER_ABOVE_MAXIMUM",
                    message=f"Value {payload} > maximum {schema['maximum']}.",
                    target=path,
                )
            )

    if isinstance(payload, list):
        min_items = schema.get("minItems")
        if min_items is not None and len(payload) < min_items:
            findings.append(
                GateFinding(
                    gate="json_contract",
                    severity=Severity.ERROR,
                    code="ARRAY_TOO_SHORT",
                    message=f"Array length {len(payload)} < minItems {min_items}.",
                    target=path,
                )
            )
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(payload):
                findings.extend(
                    validate_json_contract(item, item_schema, path=f"{path}[{idx}]")
                )

    if isinstance(payload, dict):
        required = schema.get("required", ())
        for key in required:
            if key not in payload:
                findings.append(
                    GateFinding(
                        gate="json_contract",
                        severity=Severity.ERROR,
                        code="MISSING_REQUIRED_KEY",
                        message=f"Missing required property {key!r}.",
                        target=f"{path}.{key}",
                    )
                )
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in sorted(payload.keys()):
                if key not in properties:
                    findings.append(
                        GateFinding(
                            gate="json_contract",
                            severity=Severity.ERROR,
                            code="UNEXPECTED_ADDITIONAL_PROPERTY",
                            message=f"Unexpected additional property {key!r}.",
                            target=f"{path}.{key}",
                        )
                    )
        for key, prop_schema in properties.items():
            if key in payload:
                findings.extend(
                    validate_json_contract(
                        payload[key], prop_schema, path=f"{path}.{key}"
                    )
                )

    return findings


def evaluate_golden_regression(
    golden_cases: Sequence[Mapping[str, Any]],
    runner: Callable[[str], Mapping[str, Any]],
    *,
    schema: Mapping[str, Any],
    min_pass_rate: float = 1.0,
) -> tuple[float, list[GateFinding]]:
    """Run deterministic golden-dataset regression against an AI/prompt pipeline."""
    findings: list[GateFinding] = []
    if not golden_cases:
        return 0.0, [
            GateFinding(
                gate="golden_regression",
                severity=Severity.ERROR,
                code="EMPTY_GOLDEN_SUITE",
                message="Golden regression suite cannot be empty.",
            )
        ]

    passed_cases = 0
    for case in golden_cases:
        case_id = str(case["id"])
        output = runner(str(case["input"]))
        case_errors = validate_json_contract(output, schema, path=f"case[{case_id}]")

        for must_include in case.get("must_include", ()):
            serialized = json.dumps(output, sort_keys=True)
            if must_include not in serialized:
                case_errors.append(
                    GateFinding(
                        gate="golden_regression",
                        severity=Severity.ERROR,
                        code="MISSING_EXPECTED_SIGNAL",
                        message=f"Expected token {must_include!r} missing from output.",
                        target=case_id,
                    )
                )

        for must_exclude in case.get("must_exclude", ()):
            serialized = json.dumps(output, sort_keys=True).lower()
            if must_exclude.lower() in serialized:
                case_errors.append(
                    GateFinding(
                        gate="golden_regression",
                        severity=Severity.CRITICAL,
                        code="HALLUCINATION_OR_FORBIDDEN_OUTPUT",
                        message=f"Forbidden output token {must_exclude!r} detected.",
                        target=case_id,
                    )
                )

        if not case_errors:
            passed_cases += 1
        else:
            findings.extend(case_errors)

    pass_rate = passed_cases / len(golden_cases)
    if pass_rate < min_pass_rate:
        findings.append(
            GateFinding(
                gate="golden_regression",
                severity=Severity.CRITICAL,
                code="PASS_RATE_BELOW_GATE",
                message=(
                    f"Golden pass rate {pass_rate:.2%} is below threshold "
                    f"{min_pass_rate:.2%}."
                ),
            )
        )
    return pass_rate, findings


# ---------------------------------------------------------------------------
# 8. End-to-End Fail-Fast Pre-Flight Pipeline Orchestrator (Chapter 9)
# ---------------------------------------------------------------------------

def run_preflight_pipeline(
    *,
    release_id: str,
    generated_at_utc: str,
    primary_dir: Path,
    mirror_dir: Path | None = None,
    epub_path: Path | None = None,
    zip_path: Path | None = None,
    forbidden_terms: Sequence[str] = (),
    check_permissions: bool = True,
) -> tuple[ReleaseExitCode, GateReport]:
    """Execute all release gates and return a deterministic exit code + JSON report."""
    report = GateReport(release_id=release_id, generated_at_utc=generated_at_utc)

    # Gate 1: Bytecode hygiene
    for finding in audit_bytecode_hygiene(primary_dir):
        report.add(finding)

    # Gate 2: Offline security scan on text files
    text_exts = {".md", ".py", ".svg", ".txt", ".json", ".xhtml", ".xml", ".css"}
    scanned_files = 0
    for dirpath, dirnames, filenames in os.walk(primary_dir):
        dirnames.sort()
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in text_exts:
                scanned_files += 1
                rel = fpath.relative_to(primary_dir).as_posix()
                content = fpath.read_text(encoding="utf-8", errors="replace")
                for finding in scan_text_security(
                    content, target=rel, forbidden_terms=forbidden_terms
                ):
                    report.add(finding)
    report.metrics["scanned_text_files"] = scanned_files

    # Gate 3: POSIX permissions
    if check_permissions:
        for finding in audit_posix_permissions(primary_dir):
            report.add(finding)

    # Gate 4: EPUB 3.0 compliance
    if epub_path is not None:
        for finding in audit_epub_package(epub_path):
            report.add(finding)

    # Gate 5: Delivery ZIP security & CRC
    if zip_path is not None:
        for finding in audit_delivery_zip(zip_path):
            report.add(finding)

    # Gate 6: Dual-track SHA-256 verification
    if mirror_dir is not None:
        for finding in verify_dual_track_sync(primary_dir, mirror_dir):
            report.add(finding)

    if report.passed:
        return ReleaseExitCode.PASS, report

    # Map highest-priority failure category to deterministic POSIX exit code
    gates_failed = {
        f.gate for f in report.findings if f.severity in (Severity.ERROR, Severity.CRITICAL)
    }
    if "offline_security" in gates_failed or "posix_permissions" in gates_failed:
        return ReleaseExitCode.SECURITY_POLICY_VIOLATION, report
    if "dual_track_sync" in gates_failed:
        return ReleaseExitCode.INTEGRITY_OR_SYNC_MISMATCH, report
    if "epub3_audit" in gates_failed or "zip_audit" in gates_failed:
        return ReleaseExitCode.PACKAGING_SPEC_VIOLATION, report
    return ReleaseExitCode.QA_GATE_FAILED, report


if __name__ == "__main__":
    # Minimal self-check entrypoint when invoked directly
    sys.stdout.write(
        json.dumps(
            {
                "module": "release_qa_engine",
                "python": sys.version.split()[0],
                "dont_write_bytecode": sys.dont_write_bytecode,
            },
            sort_keys=True,
        )
        + "\n"
    )
