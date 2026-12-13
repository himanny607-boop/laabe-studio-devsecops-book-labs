#!/usr/bin/env python3
"""
Book256 Zero-Dependency Lab — Module 2:
SLSA v1.0 DSSE Build Provenance, CycloneDX/SPDX SBOM Generator & Lockfile Policy Verifier.

Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import unquote

IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
PURL_RE = re.compile(r"^pkg:([a-z0-9.+-]+)/(?:([^@?#]+)/)?([^/@?#]+)(?:@([^?#]+))?(?:\?([^#]+))?(?:#(.+))?$")


@dataclass(frozen=True)
class ArtifactSubject:
    name: str
    sha256: str


@dataclass(frozen=True)
class SBOMComponent:
    name: str
    version: str
    purl: str
    license_id: str
    sha256: str = ""
    cve_ids: tuple[str, ...] = ()
    max_cvss: float = 0.0


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (PAE) per secure-systems-lab specification."""
    pt_bytes = payload_type.encode("utf-8")
    return b"DSSEv1 " + f"{len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload)} ".encode("ascii") + payload


def build_slsa_statement(
    *,
    subjects: list[ArtifactSubject],
    builder_id: str,
    build_type: str,
    repo_uri: str,
    commit_sha: str,
    workflow_path: str,
    invocation_id: str,
    started_on: str,
    finished_on: str,
    dependencies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not subjects:
        raise ValueError("SLSA statement requires at least one subject")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
        raise ValueError("commit_sha must be a 40-character hexadecimal git commit SHA")
    for s in subjects:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", s.sha256):
            raise ValueError(f"Subject {s.name} sha256 must be 64 hex characters")
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": s.name, "digest": {"sha256": s.sha256.lower()}} for s in subjects],
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": build_type,
                "externalParameters": {
                    "workflow": {
                        "ref": commit_sha.lower(),
                        "repository": repo_uri,
                        "path": workflow_path,
                    }
                },
                "resolvedDependencies": dependencies or [
                    {"uri": f"git+{repo_uri}@{commit_sha.lower()}", "digest": {"gitCommit": commit_sha.lower()}}
                ],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "invocationId": invocation_id,
                    "startedOn": started_on,
                    "finishedOn": finished_on,
                },
            },
        },
    }


def sign_dsse_envelope(statement: dict[str, Any], signing_key: bytes, key_id: str = "ci-ephemeral-k1") -> dict[str, Any]:
    if len(signing_key) < 16:
        raise ValueError("signing_key must be at least 16 bytes")
    payload = canonical_json(statement)
    pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, payload)
    mac = hmac.new(signing_key, pae, hashlib.sha256).digest()
    return {
        "payloadType": IN_TOTO_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id,
                "sig": base64.b64encode(mac).decode("ascii"),
            }
        ],
    }


def verify_dsse_provenance(
    envelope: dict[str, Any],
    *,
    signing_key: bytes,
    expected_artifact_name: str,
    expected_sha256: str,
    allowed_builders: set[str],
    allowed_repos: set[str],
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if envelope.get("payloadType") != IN_TOTO_PAYLOAD_TYPE:
        errors.append("Invalid DSSE payloadType")
        return False, errors

    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
    except Exception:
        errors.append("Malformed base64 DSSE payload")
        return False, errors

    sigs = envelope.get("signatures", [])
    if not sigs:
        errors.append("DSSE envelope contains no signatures")
        return False, errors

    pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, payload)
    expected_mac = hmac.new(signing_key, pae, hashlib.sha256).digest()
    sig_valid = False
    for entry in sigs:
        try:
            got = base64.b64decode(entry.get("sig", ""), validate=True)
            if hmac.compare_digest(got, expected_mac):
                sig_valid = True
                break
        except Exception:
            continue
    if not sig_valid:
        errors.append("DSSE cryptographic signature verification failed")

    try:
        stmt = json.loads(payload.decode("utf-8"))
    except Exception:
        errors.append("DSSE payload is not valid UTF-8 JSON")
        return False, errors

    if stmt.get("predicateType") != SLSA_PREDICATE_TYPE:
        errors.append("Unexpected predicateType (expected SLSA v1)")

    subjects = stmt.get("subject", [])
    matched_subject = any(
        s.get("name") == expected_artifact_name
        and s.get("digest", {}).get("sha256", "").lower() == expected_sha256.lower()
        for s in subjects
    )
    if not matched_subject:
        errors.append(f"Artifact subject/digest mismatch for {expected_artifact_name}")

    pred = stmt.get("predicate", {})
    builder_id = pred.get("runDetails", {}).get("builder", {}).get("id", "")
    if builder_id not in allowed_builders:
        errors.append(f"Untrusted builder ID: {builder_id}")

    repo_uri = pred.get("buildDefinition", {}).get("externalParameters", {}).get("workflow", {}).get("repository", "")
    if repo_uri not in allowed_repos:
        errors.append(f"Untrusted source repository: {repo_uri}")

    return len(errors) == 0, errors


def parse_purl(purl: str) -> dict[str, str]:
    m = PURL_RE.match(purl.strip())
    if not m:
        raise ValueError(f"Invalid PURL format: {purl}")
    ptype, namespace, name, version, qualifiers, subpath = m.groups()
    return {
        "type": ptype,
        "namespace": unquote(namespace) if namespace else "",
        "name": unquote(name),
        "version": unquote(version) if version else "",
        "qualifiers": qualifiers or "",
        "subpath": subpath or "",
    }


def generate_cyclonedx_sbom(
    app_name: str,
    app_version: str,
    components: list[SBOMComponent],
    serial_number: str = "urn:uuid:00000000-0000-4000-8000-000000000256",
) -> dict[str, Any]:
    cdx_components = []
    for c in sorted(components, key=lambda x: (x.name, x.version)):
        parse_purl(c.purl)
        item: dict[str, Any] = {
            "type": "library",
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
            "licenses": [{"license": {"id": c.license_id}}],
        }
        if c.sha256:
            item["hashes"] = [{"alg": "SHA-256", "content": c.sha256.lower()}]
        cdx_components.append(item)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": app_name, "version": app_version},
        },
        "components": cdx_components,
    }


def generate_spdx_sbom(app_name: str, app_version: str, components: list[SBOMComponent]) -> dict[str, Any]:
    pkgs = []
    for idx, c in enumerate(sorted(components, key=lambda x: (x.name, x.version)), 1):
        parse_purl(c.purl)
        pkg: dict[str, Any] = {
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": c.name,
            "versionInfo": c.version,
            "licenseConcluded": c.license_id,
            "externalRefs": [
                {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl}
            ],
        }
        if c.sha256:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": c.sha256.lower()}]
        pkgs.append(pkg)
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{app_name}-{app_version}",
        "packages": pkgs,
    }


def evaluate_sbom_policy(
    components: list[SBOMComponent],
    *,
    denied_licenses: set[str] | None = None,
    max_allowed_cvss: float = 7.0,
    require_hashes: bool = True,
) -> dict[str, Any]:
    denied = denied_licenses if denied_licenses is not None else {"AGPL-3.0-only", "GPL-3.0-only", "SSPL-1.0", "UNKNOWN"}
    violations: list[dict[str, Any]] = []
    for c in components:
        try:
            parsed = parse_purl(c.purl)
            if not parsed["version"]:
                violations.append({"component": c.name, "code": "PURL_UNPINNED", "detail": f"Missing version in {c.purl}"})
        except ValueError as exc:
            violations.append({"component": c.name, "code": "PURL_INVALID", "detail": str(exc)})

        if c.license_id in denied:
            violations.append({"component": c.name, "code": "LICENSE_DENIED", "detail": f"Denied license {c.license_id}"})

        if c.max_cvss >= max_allowed_cvss:
            violations.append(
                {
                    "component": c.name,
                    "code": "CVE_THRESHOLD_EXCEEDED",
                    "detail": f"CVSS {c.max_cvss:.1f} >= {max_allowed_cvss:.1f} ({','.join(c.cve_ids)})",
                }
            )

        if require_hashes and not re.fullmatch(r"[0-9a-fA-F]{64}", c.sha256):
            violations.append({"component": c.name, "code": "MISSING_SHA256", "detail": "Missing valid 64-hex SHA-256"})

    return {
        "passed": len(violations) == 0,
        "components_checked": len(components),
        "violation_count": len(violations),
        "violations": violations,
    }


def audit_lockfile_drift(
    declared_pins: dict[str, str],
    resolved_lock: dict[str, dict[str, str]],
) -> dict[str, Any]:
    """Verify every declared dependency matches exact locked version and integrity hash."""
    issues: list[dict[str, str]] = []
    for pkg, expected_ver in sorted(declared_pins.items()):
        if expected_ver.startswith(("^", "~", ">", "<", "*")) or expected_ver == "latest":
            issues.append({"package": pkg, "code": "FLOATING_RANGE", "detail": f"Mutable version spec `{expected_ver}`"})
        if pkg not in resolved_lock:
            issues.append({"package": pkg, "code": "MISSING_IN_LOCK", "detail": "Package absent from lockfile"})
            continue
        entry = resolved_lock[pkg]
        if entry.get("version") != expected_ver and not expected_ver.startswith(("^", "~", ">", "<", "*")):
            issues.append(
                {
                    "package": pkg,
                    "code": "VERSION_DRIFT",
                    "detail": f"Declared {expected_ver} != locked {entry.get('version')}",
                }
            )
        digest = entry.get("sha256", "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            issues.append({"package": pkg, "code": "INVALID_HASH", "detail": "Missing or malformed SHA-256 lock hash"})

    for pkg in sorted(resolved_lock.keys()):
        if pkg not in declared_pins:
            issues.append({"package": pkg, "code": "UNDECLARED_LOCK_ENTRY", "detail": "Unexpected extra lockfile package"})

    return {"clean": len(issues) == 0, "issues": issues}
