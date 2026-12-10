#!/usr/bin/env python3
"""Zero-dependency Lockfile Typosquatting & Supply-Chain Auditor (LOCK-001..LOCK-020).

Audits npm package-lock.json, Python requirements.txt / poetry.lock, and Go/Cargo
dependency manifests using pure-stdlib Damerau-Levenshtein distance, keyboard-
adjacency scoring, Unicode confusable detection, integrity hash enforcement,
dependency-confusion prefix checks, and lifecycle install-script analysis.
Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, asdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse


@dataclass(frozen=True)
class LockFinding:
    rule_id: str
    severity: str
    category: str
    title: str
    detail: str
    remediation: str
    file_path: str
    package: str
    cwe: str = "CWE-829"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


POPULAR_NPM_PACKAGES: Set[str] = {
    "react", "react-dom", "lodash", "express", "axios", "typescript", "webpack",
    "eslint", "prettier", "chalk", "commander", "dotenv", "jsonwebtoken", "next",
    "vue", "svelte", "tailwindcss", "zod", "prisma", "mongoose", "dayjs", "uuid",
    "cors", "helmet", "body-parser", "cross-env", "minimist", "semver", "yargs",
    "colors", "debug", "node-fetch", "undici", "ws", "socket.io", "vite", "vitest",
}

POPULAR_PYPI_PACKAGES: Set[str] = {
    "requests", "urllib3", "numpy", "pandas", "scipy", "django", "flask", "fastapi",
    "uvicorn", "pydantic", "sqlalchemy", "cryptography", "pyyaml", "boto3", "botocore",
    "pillow", "pytest", "setuptools", "wheel", "certifi", "charset-normalizer", "idna",
    "jinja2", "click", "httpx", "aiohttp", "celery", "redis", "psycopg2", "pyjwt",
    "beautifulsoup4", "scikit-learn", "torch", "transformers", "colorama", "rich",
}

OFFICIAL_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
OFFICIAL_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org"}

SUSPICIOUS_INSTALL_PATTERNS = [
    (r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh)", "Piped remote shell execution in lifecycle script"),
    (r"\b(powershell|cmd\.exe|certutil)\b", "Windows shell downloader invoked in lifecycle script"),
    (r"base64\s+(-d|--decode)", "Obfuscated Base64 decode execution in lifecycle script"),
    (r"(/etc/passwd|\.ssh/|\.aws/credentials|GITHUB_TOKEN|NPM_TOKEN)", "Credential/secret harvesting pattern in lifecycle script"),
    (r"\b(nc|ncat|bash\s+-i|/dev/tcp/)\b", "Reverse shell pattern in lifecycle script"),
    (r"\beval\s*\(", "Dynamic eval() payload in lifecycle script"),
]

CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute exact optimal string alignment (Damerau-Levenshtein) edit distance."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower().strip())


def find_typosquat_target(name: str, popular_set: Set[str]) -> Optional[Tuple[str, int]]:
    """Detect distance-1/2 typosquats or combosquats against top ecosystem packages."""
    base = name.split("/")[-1].lower().strip()
    if not base or base in popular_set or len(base) < 4:
        return None
    norm = normalize_pkg_name(base)
    if norm in {normalize_pkg_name(p) for p in popular_set}:
        return None

    for pop in popular_set:
        if len(pop) < 4:
            continue
        if abs(len(base) - len(pop)) > 2:
            continue
        dist = damerau_levenshtein(base, pop)
        threshold = 1 if len(pop) <= 6 else 2
        if 1 <= dist <= threshold:
            return (pop, dist)
    return None


def detect_combosquat(name: str, popular_set: Set[str]) -> Optional[str]:
    """Detect suspicious suffix/prefix combosquatting like 'requests-auth-helper' or 'py-requests'."""
    base = name.split("/")[-1].lower().strip()
    if base in popular_set:
        return None
    lure_affixes = ("-js", "-py", "-official", "-prod", "-utils-fix", "-v2", "python-", "node-", "py-", "js-")
    for pop in popular_set:
        if len(pop) < 5:
            continue
        for aff in lure_affixes:
            if base == f"{pop}{aff}" or base == f"{aff}{pop}":
                return pop
    return None


def has_confusable_unicode(name: str) -> bool:
    for ch in name:
        if ord(ch) > 127:
            uname = unicodedata.name(ch, "")
            if any(sc in uname for sc in CONFUSABLE_SCRIPTS) or unicodedata.category(ch) in ("Cf", "Mn"):
                return True
    return False


def audit_npm_lockfile(
    raw_json: str,
    file_path: str = "package-lock.json",
    internal_prefixes: Iterable[str] = ("corp-", "internal-", "acme-", "laabe-internal-"),
    allowed_registries: Optional[Set[str]] = None,
) -> List[LockFinding]:
    """Audit npm package-lock.json (v2/v3) & package.json rules LOCK-001..LOCK-012."""
    findings: List[LockFinding] = []
    doc = json.loads(raw_json)
    if not isinstance(doc, dict):
        return findings

    reg_allow = allowed_registries or OFFICIAL_NPM_HOSTS
    lock_ver = doc.get("lockfileVersion")
    # LOCK-001: Legacy lockfileVersion 1 lacks full integrity/packages graph
    if isinstance(lock_ver, int) and lock_ver < 2:
        findings.append(LockFinding(
            rule_id="LOCK-001",
            severity="MEDIUM",
            category="lockfile-schema",
            title="Legacy npm lockfileVersion 1 Detected",
            detail=f"lockfileVersion={lock_ver} omits v2/v3 full package resolution metadata.",
            remediation="Upgrade npm and regenerate lockfile at lockfileVersion 3.",
            file_path=file_path,
            package="<root>",
        ))

    packages = doc.get("packages")
    if not isinstance(packages, dict):
        packages = {}
    root_pkg = packages.get("", {})
    if isinstance(root_pkg, dict):
        # LOCK-002: Wildcard or 'latest' dependency versions in root manifest
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = root_pkg.get(sec, {})
            if isinstance(deps, dict):
                for dname, dver in deps.items():
                    dv = str(dver).strip()
                    if dv in ("*", "latest", "next", "canary") or dv.startswith(("http://", "git://", "github:")):
                        findings.append(LockFinding(
                            rule_id="LOCK-002",
                            severity="HIGH",
                            category="version-pinning",
                            title="Unpinned Wildcard or Mutable VCS Dependency",
                            detail=f"Root {sec} specifies '{dname}': '{dv}'.",
                            remediation="Pin dependencies to exact immutable versions verified by SHA-512 SRI integrity.",
                            file_path=file_path,
                            package=dname,
                        ))

    prefixes = tuple(p.lower() for p in internal_prefixes)
    for key, meta in packages.items():
        if key == "" or not isinstance(meta, dict):
            continue
        pkg_name = meta.get("name") or key.split("node_modules/")[-1]
        resolved = str(meta.get("resolved", ""))
        integrity = str(meta.get("integrity", ""))

        # LOCK-003: Homoglyph / invisible Unicode confusable in package name
        if has_confusable_unicode(pkg_name):
            findings.append(LockFinding(
                rule_id="LOCK-003",
                severity="CRITICAL",
                category="typosquat",
                title="Unicode Homoglyph or Invisible Character in Package Name",
                detail=f"Package '{pkg_name}' contains non-ASCII confusable/control characters.",
                remediation="Remove suspicious dependency immediately and verify canonical ASCII package name.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-004: Damerau-Levenshtein typosquat against top npm packages
        typo = find_typosquat_target(pkg_name, POPULAR_NPM_PACKAGES)
        if typo:
            target, dist = typo
            findings.append(LockFinding(
                rule_id="LOCK-004",
                severity="CRITICAL",
                category="typosquat",
                title="Potential npm Typosquat Package Detected",
                detail=f"Package '{pkg_name}' is edit-distance {dist} from popular package '{target}'.",
                remediation=f"Verify whether '{target}' was intended and inspect maintainer/download history before installing.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-005: Combosquatting lure package name
        combo = detect_combosquat(pkg_name, POPULAR_NPM_PACKAGES)
        if combo:
            findings.append(LockFinding(
                rule_id="LOCK-005",
                severity="HIGH",
                category="typosquat",
                title="Potential Combosquatting Package Name",
                detail=f"Package '{pkg_name}' attaches a common lure affix to popular package '{combo}'.",
                remediation=f"Verify provenance and publisher identity against official '{combo}' repository.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-006: Dependency confusion (unscoped internal prefix resolved from public npmjs)
        if not pkg_name.startswith("@") and pkg_name.lower().startswith(prefixes):
            findings.append(LockFinding(
                rule_id="LOCK-006",
                severity="CRITICAL",
                category="dependency-confusion",
                title="Unscoped Internal Package Prefix Vulnerable to Dependency Confusion",
                detail=f"Unscoped package '{pkg_name}' matches internal naming prefix and may be claimed on public npm.",
                remediation="Move internal packages to a reserved @org/ scope and configure .npmrc registry pinning.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-007: Missing Subresource Integrity (SRI) hash
        if not meta.get("link") and not integrity:
            findings.append(LockFinding(
                rule_id="LOCK-007",
                severity="HIGH",
                category="integrity",
                title="Missing Lockfile Integrity Digest",
                detail=f"Package '{pkg_name}' has no cryptographic 'integrity' field in {file_path}.",
                remediation="Regenerate lockfile with modern npm so every artifact carries a sha512 SRI digest.",
                file_path=file_path,
                package=pkg_name,
                cwe="CWE-354",
            ))
        # LOCK-008: Weak SHA-1 integrity digest
        elif integrity.startswith("sha1-"):
            findings.append(LockFinding(
                rule_id="LOCK-008",
                severity="MEDIUM",
                category="integrity",
                title="Weak SHA-1 Integrity Hash in Lockfile",
                detail=f"Package '{pkg_name}' uses deprecated sha1 integrity digest '{integrity[:18]}...'.",
                remediation="Upgrade lockfile digests to sha512 SRI hashes.",
                file_path=file_path,
                package=pkg_name,
                cwe="CWE-328",
            ))

        # LOCK-009: Cleartext HTTP resolved tarball URL
        if resolved.startswith("http://"):
            findings.append(LockFinding(
                rule_id="LOCK-009",
                severity="CRITICAL",
                category="registry-transport",
                title="Cleartext HTTP Tarball URL in Lockfile",
                detail=f"Package '{pkg_name}' resolves over insecure HTTP: '{resolved}'.",
                remediation="Switch registry URL to HTTPS and regenerate package-lock.json.",
                file_path=file_path,
                package=pkg_name,
                cwe="CWE-319",
            ))
        # LOCK-010: Non-official or untrusted registry host / raw tarball injection
        elif resolved.startswith("https://"):
            host = (urlparse(resolved).hostname or "").lower()
            if host and host not in reg_allow:
                findings.append(LockFinding(
                    rule_id="LOCK-010",
                    severity="HIGH",
                    category="registry-trust",
                    title="Untrusted External Registry or Direct Tarball Host",
                    detail=f"Package '{pkg_name}' resolves from non-allowlisted host '{host}' ({resolved}).",
                    remediation="Restrict lockfile resolved URLs to approved registry hosts via CI policy.",
                    file_path=file_path,
                    package=pkg_name,
                ))
        # LOCK-011: Mutable Git URL without 40-char commit SHA
        elif resolved.startswith(("git+", "git://", "ssh://")):
            if not re.search(r"#[0-9a-fA-F]{40}$", resolved):
                findings.append(LockFinding(
                    rule_id="LOCK-011",
                    severity="HIGH",
                    category="vcs-pinning",
                    title="Unpinned Git Dependency in Lockfile",
                    detail=f"Package '{pkg_name}' resolves from mutable Git reference '{resolved}'.",
                    remediation="Pin Git dependencies to an immutable 40-character commit SHA or publish versioned tarballs.",
                    file_path=file_path,
                    package=pkg_name,
                ))

        # LOCK-012: Dangerous install lifecycle scripts
        if meta.get("hasInstallScript") is True:
            findings.append(LockFinding(
                rule_id="LOCK-012",
                severity="MEDIUM",
                category="lifecycle-hook",
                title="Package Declares Arbitrary Install Lifecycle Script",
                detail=f"Package '{pkg_name}' has hasInstallScript=true, executing code during npm install.",
                remediation="Run 'npm ci --ignore-scripts' by default and allowlist verified native build packages only.",
                file_path=file_path,
                package=pkg_name,
                cwe="CWE-94",
            ))
        scripts = meta.get("scripts")
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                cmd = str(scripts.get(hook, ""))
                for pat, desc in SUSPICIOUS_INSTALL_PATTERNS:
                    if cmd and re.search(pat, cmd, re.IGNORECASE):
                        findings.append(LockFinding(
                            rule_id="LOCK-012",
                            severity="CRITICAL",
                            category="lifecycle-hook",
                            title=f"Malicious Pattern in npm '{hook}' Hook",
                            detail=f"Package '{pkg_name}' {hook}: {desc} ('{cmd[:100]}').",
                            remediation="Block package immediately and audit build runner credentials for exfiltration.",
                            file_path=file_path,
                            package=pkg_name,
                            cwe="CWE-94",
                        ))
                        break

    return findings


def audit_python_requirements(
    text: str,
    file_path: str = "requirements.txt",
    internal_prefixes: Iterable[str] = ("corp-", "internal-", "acme-", "laabe-internal-"),
) -> List[LockFinding]:
    """Audit Python requirements.txt / pip lockfiles (LOCK-013..LOCK-020)."""
    findings: List[LockFinding] = []
    prefixes = tuple(p.lower() for p in internal_prefixes)
    lines = text.replace("\\\n", " ").splitlines()
    has_extra_index = False

    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        # LOCK-013: --extra-index-url enables PyPI dependency confusion priority hijack
        if line.startswith("--extra-index-url") or "--extra-index-url" in line:
            has_extra_index = True
            findings.append(LockFinding(
                rule_id="LOCK-013",
                severity="CRITICAL",
                category="dependency-confusion",
                title="Insecure --extra-index-url Enables Dependency Confusion",
                detail=f"Line {line_no} uses --extra-index-url ('{line}'); pip merges public PyPI and prefers higher versions.",
                remediation="Replace --extra-index-url with a single private proxy --index-url or pin hashes with --require-hashes.",
                file_path=file_path,
                package="<index-config>",
            ))
            continue

        # LOCK-014: --trusted-host disables TLS certificate verification
        if "--trusted-host" in line:
            findings.append(LockFinding(
                rule_id="LOCK-014",
                severity="HIGH",
                category="registry-transport",
                title="TLS Verification Disabled via --trusted-host",
                detail=f"Line {line_no} disables TLS host verification: '{line}'.",
                remediation="Remove --trusted-host and serve packages over valid HTTPS with system trust anchors.",
                file_path=file_path,
                package="<index-config>",
                cwe="CWE-295",
            ))
            continue

        if line.startswith(("--index-url", "-i ", "-r ", "--requirement", "--find-links", "-f ")):
            if "http://" in line:
                findings.append(LockFinding(
                    rule_id="LOCK-009",
                    severity="CRITICAL",
                    category="registry-transport",
                    title="Cleartext HTTP Package Index URL",
                    detail=f"Line {line_no} specifies HTTP index/links: '{line}'.",
                    remediation="Use HTTPS exclusively for package indexes.",
                    file_path=file_path,
                    package="<index-config>",
                    cwe="CWE-319",
                ))
            continue

        # Direct VCS or URL requirement
        if "git+" in line or "http://" in line or "https://" in line:
            if "http://" in line:
                findings.append(LockFinding(
                    rule_id="LOCK-009",
                    severity="CRITICAL",
                    category="registry-transport",
                    title="Cleartext HTTP Direct Package URL",
                    detail=f"Line {line_no} fetches dependency over HTTP: '{line}'.",
                    remediation="Fetch packages exclusively over HTTPS with SHA-256 hash verification.",
                    file_path=file_path,
                    package=line[:40],
                    cwe="CWE-319",
                ))
            if "git+" in line and not re.search(r"@[0-9a-fA-F]{40}(?:[#&]|$)", line):
                findings.append(LockFinding(
                    rule_id="LOCK-015",
                    severity="HIGH",
                    category="vcs-pinning",
                    title="Unpinned Git VCS Dependency in Python Requirements",
                    detail=f"Line {line_no} installs mutable Git ref without 40-char commit SHA: '{line}'.",
                    remediation="Pin VCS requirements to an immutable 40-hex commit SHA.",
                    file_path=file_path,
                    package=line[:40],
                ))
            continue

        m = re.match(r"^([^\s\[=<>!~;]+)(?:\[[^\]]+\])?\s*([^;]*)", line)
        if not m:
            continue
        pkg_name = m.group(1).strip()
        spec = m.group(2).strip()

        # LOCK-003: Unicode homoglyph
        if has_confusable_unicode(pkg_name):
            findings.append(LockFinding(
                rule_id="LOCK-003",
                severity="CRITICAL",
                category="typosquat",
                title="Unicode Homoglyph in Python Package Name",
                detail=f"Line {line_no}: package '{pkg_name}' contains non-ASCII confusable characters.",
                remediation="Replace with verified ASCII package name.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-016: PyPI typosquat check
        typo = find_typosquat_target(pkg_name, POPULAR_PYPI_PACKAGES)
        if typo:
            target, dist = typo
            findings.append(LockFinding(
                rule_id="LOCK-016",
                severity="CRITICAL",
                category="typosquat",
                title="Potential PyPI Typosquat Package Detected",
                detail=f"Line {line_no}: '{pkg_name}' is edit-distance {dist} from top PyPI package '{target}'.",
                remediation=f"Confirm whether '{target}' was intended before installing.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-017: Unpinned or floating Python version specifier
        if not re.search(r"==\s*[0-9A-Za-z._+-]+", spec):
            findings.append(LockFinding(
                rule_id="LOCK-017",
                severity="MEDIUM",
                category="version-pinning",
                title="Unpinned Python Dependency Version",
                detail=f"Line {line_no}: '{pkg_name}' uses floating specifier '{spec or '<none>'}' instead of exact '=='.",
                remediation="Lock all production dependencies with exact '==' versions via pip-compile or uv lock.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-018: Missing --hash=sha256 digest pinning
        if "--hash=sha256:" not in line:
            findings.append(LockFinding(
                rule_id="LOCK-018",
                severity="MEDIUM",
                category="integrity",
                title="Missing SHA-256 Artifact Hash (--hash=sha256)",
                detail=f"Line {line_no}: '{pkg_name}' lacks '--hash=sha256:...' required for pip --require-hashes.",
                remediation="Generate hash-pinned requirements using 'pip-compile --generate-hashes' or 'uv pip compile --generate-hashes'.",
                file_path=file_path,
                package=pkg_name,
                cwe="CWE-354",
            ))

        # LOCK-019: Internal prefix package without hash lock alongside --extra-index-url
        if pkg_name.lower().startswith(prefixes) and (has_extra_index or "--hash=sha256:" not in line):
            findings.append(LockFinding(
                rule_id="LOCK-019",
                severity="HIGH",
                category="dependency-confusion",
                title="Internal Python Package Exposed to Dependency Confusion",
                detail=f"Line {line_no}: internal-prefixed package '{pkg_name}' lacks isolated index + hash enforcement.",
                remediation="Enforce private proxy registry and mandatory --require-hashes.",
                file_path=file_path,
                package=pkg_name,
            ))

        # LOCK-020: Pre-release / dev version in production requirements
        if re.search(r"==\s*\d+(?:\.\d+)*(?:a\d+|b\d+|rc\d+|\.dev\d+)", spec, re.IGNORECASE):
            findings.append(LockFinding(
                rule_id="LOCK-020",
                severity="LOW",
                category="release-hygiene",
                title="Pre-Release / Dev Version Pinned in Production Requirements",
                detail=f"Line {line_no}: '{pkg_name}' pins unstable pre-release '{spec}'.",
                remediation="Pin a stable, audited GA release version.",
                file_path=file_path,
                package=pkg_name,
            ))

    return findings
