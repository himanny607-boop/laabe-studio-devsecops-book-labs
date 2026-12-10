#!/usr/bin/env python3
"""Zero-dependency CycloneDX 1.4/1.5, SPDX 2.2/2.3 & OpenVEX v0.2.0 Auditor.

Implements:
- Native CycloneDX 1.4/1.5 JSON and SPDX 2.2/2.3 JSON parsing
- NTIA Minimum Elements compliance checks (7 mandatory criteria)
- Cryptographic hash integrity verification (flags missing & weak MD5/SHA-1 hashes)
- Package URL (purl) parser & validator per purl-spec
- Dependency graph traversal (direct vs transitive depth, cycles, orphans)
- Open-source license policy enforcement (copyleft denylist, weak copyleft, missing/NOASSERTION)
- Native OpenVEX v0.2.0 JSON parser & 4-state exploitability state machine
  (affected, not_affected with mandatory justification validation, fixed contradiction
  checking, under_investigation SLA alerting)

Aligned with Book154 (LS-81 / tool_151). Requires only Python 3.11+ stdlib.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote

from openapi_zerotrust_auditor import SEVERITY_ORDER, SEVERITY_PENALTY


VALID_OPENVEX_STATUSES: frozenset[str] = frozenset(
    {"affected", "not_affected", "fixed", "under_investigation"}
)

VALID_OPENVEX_JUSTIFICATIONS: frozenset[str] = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)

DEFAULT_DENIED_LICENSES: frozenset[str] = frozenset(
    {
        "AGPL-3.0-ONLY",
        "AGPL-3.0-OR-LATER",
        "AGPL-3.0",
        "GPL-3.0-ONLY",
        "GPL-3.0-OR-LATER",
        "GPL-3.0",
        "GPL-2.0-ONLY",
        "GPL-2.0-OR-LATER",
        "GPL-2.0",
        "SSPL-1.0",
        "BUSL-1.1",
        "WTFPL",
        "CC-BY-NC-4.0",
    }
)

WEAK_COPYLEFT_LICENSES: frozenset[str] = frozenset(
    {
        "LGPL-2.1-ONLY",
        "LGPL-2.1-OR-LATER",
        "LGPL-3.0-ONLY",
        "LGPL-3.0-OR-LATER",
        "MPL-2.0",
        "EPL-2.0",
        "CDDL-1.0",
    }
)

STRONG_HASH_ALGS: frozenset[str] = frozenset(
    {"SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512", "BLAKE2B-256", "BLAKE3"}
)

WEAK_HASH_ALGS: frozenset[str] = frozenset({"MD5", "SHA-1", "SHA1"})


@dataclass(slots=True)
class ParsedPURL:
    """Structured Package URL parsed according to purl-spec."""

    raw: str
    pkg_type: str
    namespace: str | None
    name: str
    version: str | None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str | None = None

    def canonical_no_qualifiers(self) -> str:
        ns = f"{self.namespace}/" if self.namespace else ""
        ver = f"@{self.version}" if self.version else ""
        return f"pkg:{self.pkg_type.lower()}/{ns}{self.name}{ver}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "type": self.pkg_type,
            "namespace": self.namespace,
            "name": self.name,
            "version": self.version,
            "qualifiers": self.qualifiers,
            "subpath": self.subpath,
        }


def parse_purl(raw_purl: str) -> ParsedPURL:
    """Parse and validate a Package URL (pkg:type/namespace/name@version?q#subpath)."""
    if not isinstance(raw_purl, str) or not raw_purl.startswith("pkg:"):
        raise ValueError(f"Invalid purl scheme (must start with 'pkg:'): {raw_purl!r}")

    remainder = raw_purl[4:].lstrip("/")
    subpath: str | None = None
    if "#" in remainder:
        remainder, raw_subpath = remainder.split("#", 1)
        subpath = "/".join(
            unquote(seg) for seg in raw_subpath.strip("/").split("/") if seg and seg not in {".", ".."}
        ) or None

    qualifiers: dict[str, str] = {}
    if "?" in remainder:
        remainder, raw_q = remainder.split("?", 1)
        for k, v in parse_qsl(raw_q, keep_blank_values=False):
            qualifiers[k.lower()] = v

    if "/" not in remainder:
        raise ValueError(f"Invalid purl (missing type/name separator): {raw_purl!r}")
    pkg_type, rest = remainder.split("/", 1)
    pkg_type = pkg_type.lower().strip()
    if not re.fullmatch(r"[a-z][a-z0-9.+-]*", pkg_type):
        raise ValueError(f"Invalid purl type '{pkg_type}': {raw_purl!r}")

    version: str | None = None
    if "@" in rest:
        path_part, raw_ver = rest.rsplit("@", 1)
        version = unquote(raw_ver) if raw_ver else None
    else:
        path_part = rest

    path_part = path_part.strip("/")
    if not path_part:
        raise ValueError(f"Invalid purl (missing package name): {raw_purl!r}")

    if "/" in path_part:
        ns_raw, name_raw = path_part.rsplit("/", 1)
        namespace = "/".join(unquote(s) for s in ns_raw.split("/") if s)
        name = unquote(name_raw)
    else:
        namespace = None
        name = unquote(path_part)

    if not name:
        raise ValueError(f"Invalid purl (empty package name): {raw_purl!r}")

    return ParsedPURL(
        raw=raw_purl,
        pkg_type=pkg_type,
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=qualifiers,
        subpath=subpath,
    )


@dataclass(slots=True)
class SBOMComponent:
    """Normalized software component across CycloneDX and SPDX."""

    ref_id: str
    name: str
    version: str
    supplier: str
    purl: str | None
    cpe: str | None
    licenses: list[str]
    hashes: dict[str, str]
    component_type: str = "library"


@dataclass(slots=True)
class NormalizedSBOM:
    """Format-agnostic representation of a CycloneDX or SPDX SBOM."""

    sbom_format: str
    spec_version: str
    document_name: str
    timestamp: str | None
    authors: list[str]
    document_supplier: str | None
    root_ref: str | None
    components: list[SBOMComponent]
    dependencies: dict[str, list[str]]
    embedded_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class VEXStatement:
    """Normalized OpenVEX v0.2.0 statement."""

    vulnerability_id: str
    status: str
    products: list[str]
    subcomponents: list[str]
    justification: str | None
    impact_statement: str | None
    action_statement: str | None
    timestamp: str | None
    status_notes: str | None = None


@dataclass(slots=True)
class NormalizedVEX:
    """Parsed OpenVEX document."""

    context: str
    document_id: str
    author: str
    timestamp: str | None
    version: int
    statements: list[VEXStatement]


@dataclass(slots=True)
class SBOMFinding:
    """Single SBOM / VEX compliance or security finding."""

    rule_id: str
    title: str
    severity: str
    category: str
    component: str
    message: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "sbom_vex"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "component": self.component,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass(slots=True)
class SBOMVEXAuditReport:
    """Aggregated SBOM & OpenVEX audit report."""

    sbom_format: str
    spec_version: str
    document_name: str
    component_count: int
    ntia_checks: dict[str, bool]
    ntia_compliant: bool
    graph_stats: dict[str, Any]
    vex_summary: dict[str, Any]
    score: int
    grade: str
    findings: list[SBOMFinding]
    severity_counts: dict[str, int]
    source_file: str = "<memory>"

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": "sbom_vex_auditor",
            "source_file": self.source_file,
            "sbom_format": self.sbom_format,
            "spec_version": self.spec_version,
            "document_name": self.document_name,
            "component_count": self.component_count,
            "ntia_checks": self.ntia_checks,
            "ntia_compliant": self.ntia_compliant,
            "graph_stats": self.graph_stats,
            "vex_summary": self.vex_summary,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# SBOM & OpenVEX Supply-Chain Audit Report: {self.document_name}",
            "",
            f"- **Source**: `{self.source_file}`",
            f"- **Format**: `{self.sbom_format} {self.spec_version}` | **Components**: `{self.component_count}`",
            f"- **NTIA Minimum Elements**: `{'PASS' if self.ntia_compliant else 'FAIL'}`",
            f"- **Supply-Chain Score**: **{self.score}/100** (Grade **{self.grade}**)",
            f"- **OpenVEX Summary**: affected=`{self.vex_summary.get('affected', 0)}`, "
            f"verified_not_affected=`{self.vex_summary.get('verified_not_affected', 0)}`, "
            f"rejected_not_affected=`{self.vex_summary.get('rejected_not_affected', 0)}`, "
            f"fixed=`{self.vex_summary.get('fixed_verified', 0)}`, "
            f"under_investigation=`{self.vex_summary.get('under_investigation', 0)}`",
            "",
        ]
        if not self.findings:
            lines.append("SBOM and OpenVEX attestations satisfy all supply-chain policy gates.")
            return "\n".join(lines)
        lines.extend(
            [
                "| Rule | Severity | Category | Component | Message |",
                "|---|---|---|---|---|",
            ]
        )
        for item in self.findings:
            msg = item.message.replace("|", "\\|")
            lines.append(
                f"| `{item.rule_id}` | **{item.severity}** | `{item.category}` | `{item.component}` | {msg} |"
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# SBOM & OpenVEX Parsers
# ---------------------------------------------------------------------------


def parse_sbom_dict(doc: dict[str, Any]) -> NormalizedSBOM:
    """Parse CycloneDX 1.4/1.5 JSON or SPDX 2.2/2.3 JSON into NormalizedSBOM."""
    if not isinstance(doc, dict):
        raise ValueError("SBOM JSON root must be an object")
    if doc.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(doc)
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2."):
        return _parse_spdx(doc)
    raise ValueError(
        "Unsupported SBOM format; expected CycloneDX 1.4/1.5 ('bomFormat': 'CycloneDX') "
        "or SPDX 2.2/2.3 ('spdxVersion': 'SPDX-2.x')."
    )


def _parse_cyclonedx(doc: dict[str, Any]) -> NormalizedSBOM:
    spec_version = str(doc.get("specVersion", "unknown"))
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    timestamp = str(metadata["timestamp"]) if metadata.get("timestamp") else None

    authors: list[str] = []
    for author in metadata.get("authors") or []:
        if isinstance(author, dict) and author.get("name"):
            authors.append(str(author["name"]))
    tools = metadata.get("tools")
    if isinstance(tools, list):
        for t in tools:
            if isinstance(t, dict) and t.get("name"):
                authors.append(f"tool:{t['name']}")
    elif isinstance(tools, dict):
        for comp in tools.get("components") or []:
            if isinstance(comp, dict) and comp.get("name"):
                authors.append(f"tool:{comp['name']}")
        for svc in tools.get("services") or []:
            if isinstance(svc, dict) and svc.get("name"):
                authors.append(f"service:{svc['name']}")

    doc_supplier: str | None = None
    if isinstance(metadata.get("supplier"), dict) and metadata["supplier"].get("name"):
        doc_supplier = str(metadata["supplier"]["name"])

    root_comp = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    doc_name = str(root_comp.get("name") or doc.get("serialNumber") or "CycloneDX-BOM")
    root_ref = str(root_comp.get("bom-ref") or root_comp.get("purl") or doc_name) if root_comp else None

    components: list[SBOMComponent] = []
    for idx, comp in enumerate(doc.get("components") or []):
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "")
        version = str(comp.get("version") or "")
        ref_id = str(comp.get("bom-ref") or comp.get("purl") or f"cdx-comp-{idx}")
        supplier_obj = comp.get("supplier")
        supplier = (
            str(supplier_obj.get("name") or "")
            if isinstance(supplier_obj, dict)
            else str(comp.get("publisher") or comp.get("author") or "")
        )
        purl = str(comp["purl"]) if comp.get("purl") else None
        cpe = str(comp["cpe"]) if comp.get("cpe") else None

        licenses: list[str] = []
        for lic_entry in comp.get("licenses") or []:
            if not isinstance(lic_entry, dict):
                continue
            if lic_entry.get("expression"):
                licenses.append(str(lic_entry["expression"]))
            elif isinstance(lic_entry.get("license"), dict):
                lic_obj = lic_entry["license"]
                lic_id = lic_obj.get("id") or lic_obj.get("name")
                if lic_id:
                    licenses.append(str(lic_id))

        hashes: dict[str, str] = {}
        for h in comp.get("hashes") or []:
            if isinstance(h, dict) and h.get("alg") and h.get("content"):
                hashes[str(h["alg"]).upper()] = str(h["content"])

        components.append(
            SBOMComponent(
                ref_id=ref_id,
                name=name,
                version=version,
                supplier=supplier,
                purl=purl,
                cpe=cpe,
                licenses=licenses,
                hashes=hashes,
                component_type=str(comp.get("type") or "library"),
            )
        )

    deps: dict[str, list[str]] = {}
    for edge in doc.get("dependencies") or []:
        if not isinstance(edge, dict) or not edge.get("ref"):
            continue
        src = str(edge["ref"])
        targets = [str(t) for t in (edge.get("dependsOn") or []) if t]
        deps[src] = targets

    embedded_vulns = [
        v for v in (doc.get("vulnerabilities") or []) if isinstance(v, dict)
    ]

    return NormalizedSBOM(
        sbom_format="CycloneDX",
        spec_version=spec_version,
        document_name=doc_name,
        timestamp=timestamp,
        authors=authors,
        document_supplier=doc_supplier,
        root_ref=root_ref,
        components=components,
        dependencies=deps,
        embedded_vulnerabilities=embedded_vulns,
    )


def _parse_spdx(doc: dict[str, Any]) -> NormalizedSBOM:
    spec_version = str(doc.get("spdxVersion", "SPDX-2.3")).replace("SPDX-", "")
    doc_name = str(doc.get("name") or doc.get("SPDXID") or "SPDX-Document")
    creation = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
    timestamp = str(creation["created"]) if creation.get("created") else None
    authors = [str(c) for c in (creation.get("creators") or []) if c]

    doc_supplier: str | None = None
    for creator in authors:
        if creator.startswith("Organization:"):
            doc_supplier = creator.split(":", 1)[1].strip()
            break

    # Identify root described package from DESCRIBES relationship or documentDescribes
    root_ref: str | None = None
    describes = doc.get("documentDescribes")
    if isinstance(describes, list) and describes:
        root_ref = str(describes[0])

    components: list[SBOMComponent] = []
    for idx, pkg in enumerate(doc.get("packages") or []):
        if not isinstance(pkg, dict):
            continue
        spdx_id = str(pkg.get("SPDXID") or f"SPDXRef-Pkg-{idx}")
        name = str(pkg.get("name") or "")
        version = str(pkg.get("versionInfo") or "")
        raw_supplier = str(pkg.get("supplier") or "")
        if raw_supplier.upper() in {"NOASSERTION", "NONE"}:
            supplier = ""
        else:
            supplier = re.sub(r"^(?:Organization|Person):\s*", "", raw_supplier).strip()

        purl: str | None = None
        cpe: str | None = None
        for ext in pkg.get("externalRefs") or []:
            if not isinstance(ext, dict):
                continue
            rtype = str(ext.get("referenceType") or "").lower()
            rloc = str(ext.get("referenceLocator") or "")
            if rtype == "purl" and rloc:
                purl = rloc
            elif rtype in {"cpe23type", "cpe22type"} and rloc:
                cpe = rloc

        licenses: list[str] = []
        for field_name in ("licenseConcluded", "licenseDeclared"):
            val = pkg.get(field_name)
            if isinstance(val, str) and val.strip():
                if val.strip().upper() not in {"NOASSERTION", "NONE"}:
                    licenses.append(val.strip())
                    break

        hashes: dict[str, str] = {}
        for chk in pkg.get("checksums") or []:
            if isinstance(chk, dict) and chk.get("algorithm") and chk.get("checksumValue"):
                hashes[str(chk["algorithm"]).upper()] = str(chk["checksumValue"])

        components.append(
            SBOMComponent(
                ref_id=spdx_id,
                name=name,
                version=version,
                supplier=supplier,
                purl=purl,
                cpe=cpe,
                licenses=licenses,
                hashes=hashes,
                component_type=str(pkg.get("primaryPackagePurpose") or "library").lower(),
            )
        )

    deps: dict[str, list[str]] = {}
    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        rel_type = str(rel.get("relationshipType") or "").upper()
        src = str(rel.get("spdxElementId") or "")
        dst = str(rel.get("relatedSpdxElement") or "")
        if rel_type == "DESCRIBES" and root_ref is None and dst:
            root_ref = dst
        elif rel_type in {"DEPENDS_ON", "CONTAINS"} and src and dst:
            deps.setdefault(src, []).append(dst)
        elif rel_type == "DEPENDENCY_OF" and src and dst:
            deps.setdefault(dst, []).append(src)

    return NormalizedSBOM(
        sbom_format="SPDX",
        spec_version=spec_version,
        document_name=doc_name,
        timestamp=timestamp,
        authors=authors,
        document_supplier=doc_supplier,
        root_ref=root_ref,
        components=components,
        dependencies=deps,
    )


def parse_openvex_dict(doc: dict[str, Any]) -> NormalizedVEX:
    """Parse an OpenVEX v0.2.0 JSON document."""
    if not isinstance(doc, dict):
        raise ValueError("OpenVEX JSON root must be an object")
    context = str(doc.get("@context") or "")
    if "openvex.dev" not in context.lower():
        raise ValueError(f"Unsupported OpenVEX @context: {context!r}")

    statements: list[VEXStatement] = []
    for raw_stmt in doc.get("statements") or []:
        if not isinstance(raw_stmt, dict):
            continue
        vuln = raw_stmt.get("vulnerability")
        if isinstance(vuln, dict):
            vuln_id = str(vuln.get("name") or vuln.get("@id") or "")
        else:
            vuln_id = str(vuln or "")

        products: list[str] = []
        subcomponents: list[str] = []
        for prod in raw_stmt.get("products") or []:
            if isinstance(prod, str):
                products.append(prod)
            elif isinstance(prod, dict):
                pid = prod.get("@id") or (prod.get("identifiers") or {}).get("purl")
                if pid:
                    products.append(str(pid))
                for sub in prod.get("subcomponents") or []:
                    if isinstance(sub, str):
                        subcomponents.append(sub)
                    elif isinstance(sub, dict):
                        sid = sub.get("@id") or (sub.get("identifiers") or {}).get("purl")
                        if sid:
                            subcomponents.append(str(sid))

        statements.append(
            VEXStatement(
                vulnerability_id=vuln_id,
                status=str(raw_stmt.get("status") or "").strip().lower(),
                products=products,
                subcomponents=subcomponents,
                justification=(
                    str(raw_stmt["justification"]).strip()
                    if raw_stmt.get("justification") is not None
                    else None
                ),
                impact_statement=(
                    str(raw_stmt["impact_statement"]).strip()
                    if raw_stmt.get("impact_statement") is not None
                    else None
                ),
                action_statement=(
                    str(raw_stmt["action_statement"]).strip()
                    if raw_stmt.get("action_statement") is not None
                    else None
                ),
                timestamp=str(raw_stmt["timestamp"]) if raw_stmt.get("timestamp") else None,
                status_notes=str(raw_stmt["status_notes"]) if raw_stmt.get("status_notes") else None,
            )
        )

    return NormalizedVEX(
        context=context,
        document_id=str(doc.get("@id") or ""),
        author=str(doc.get("author") or ""),
        timestamp=str(doc["timestamp"]) if doc.get("timestamp") else None,
        version=int(doc.get("version", 1)),
        statements=statements,
    )


def load_sbom_file(path: str | Path) -> NormalizedSBOM:
    return parse_sbom_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def load_openvex_file(path: str | Path) -> NormalizedVEX:
    return parse_openvex_dict(json.loads(Path(path).read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------
# SBOM & OpenVEX Policy Engine
# ---------------------------------------------------------------------------


class SBOMVEXAuditor:
    """Audits CycloneDX/SPDX SBOMs and evaluates OpenVEX v0.2.0 exploitability gates."""

    def __init__(
        self,
        *,
        denied_licenses: frozenset[str] = DEFAULT_DENIED_LICENSES,
        require_strong_hashes: bool = True,
        under_investigation_sla_days: int = 14,
        reference_now: datetime | None = None,
    ) -> None:
        self.denied_licenses = {lic.upper() for lic in denied_licenses}
        self.require_strong_hashes = require_strong_hashes
        self.under_investigation_sla_days = under_investigation_sla_days
        self.reference_now = reference_now or datetime.now(timezone.utc)

    def audit(
        self,
        sbom: NormalizedSBOM,
        *,
        vex: NormalizedVEX | None = None,
        advisories: list[dict[str, Any]] | None = None,
        source_file: str = "<memory>",
    ) -> SBOMVEXAuditReport:
        findings: list[SBOMFinding] = []

        # 1. NTIA Minimum Elements
        ntia_checks = self._evaluate_ntia(sbom, findings)
        ntia_compliant = all(ntia_checks.values())

        # 2. Component-level checks: purl validity, cryptographic hashes, license policy
        purl_index: dict[str, SBOMComponent] = {}
        canonical_purl_index: dict[str, SBOMComponent] = {}
        name_version_index: dict[str, SBOMComponent] = {}

        for comp in sbom.components:
            comp_label = f"{comp.name}@{comp.version}" if comp.version else (comp.name or comp.ref_id)
            if comp.name and comp.version:
                name_version_index[f"{comp.name.lower()}@{comp.version.lower()}"] = comp

            # PURL check
            if comp.purl:
                try:
                    parsed = parse_purl(comp.purl)
                    purl_index[comp.purl] = comp
                    canonical_purl_index[parsed.canonical_no_qualifiers()] = comp
                except ValueError as exc:
                    findings.append(
                        SBOMFinding(
                            rule_id="SBOM-PURL-001",
                            title="Malformed Package URL (purl)",
                            severity="MEDIUM",
                            category="identifier",
                            component=comp_label,
                            message=f"Component '{comp_label}' has invalid purl '{comp.purl}': {exc}",
                            remediation="Emit RFC/purl-spec compliant package URLs (e.g., pkg:pypi/urllib3@2.2.2).",
                            evidence={"purl": comp.purl},
                        )
                    )
            else:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-PURL-002",
                        title="Component Missing Package URL (purl)",
                        severity="MEDIUM",
                        category="ntia",
                        component=comp_label,
                        message=f"Component '{comp_label}' omits a canonical 'purl', impeding deterministic CVE/VEX correlation.",
                        remediation="Populate 'purl' for every package component during SBOM generation.",
                        evidence={"ref_id": comp.ref_id},
                    )
                )

            # Cryptographic hash check
            self._check_component_hashes(comp, comp_label, findings)

            # License policy check
            self._check_component_licenses(comp, comp_label, findings)

        # 3. Dependency graph traversal
        graph_stats = self._analyze_dependency_graph(sbom, findings)

        # 4. OpenVEX state machine & vulnerability gating
        vex_summary = self._evaluate_vex_and_vulnerabilities(
            sbom=sbom,
            vex=vex,
            advisories=advisories or [],
            purl_index=purl_index,
            canonical_purl_index=canonical_purl_index,
            name_version_index=name_version_index,
            findings=findings,
        )

        score, grade = self._compute_score(findings)
        severity_counts: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
        for item in findings:
            severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1

        findings.sort(
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.component)
        )

        return SBOMVEXAuditReport(
            sbom_format=sbom.sbom_format,
            spec_version=sbom.spec_version,
            document_name=sbom.document_name,
            component_count=len(sbom.components),
            ntia_checks=ntia_checks,
            ntia_compliant=ntia_compliant,
            graph_stats=graph_stats,
            vex_summary=vex_summary,
            score=score,
            grade=grade,
            findings=findings,
            severity_counts=severity_counts,
            source_file=source_file,
        )

    def _evaluate_ntia(
        self, sbom: NormalizedSBOM, findings: list[SBOMFinding]
    ) -> dict[str, bool]:
        has_author = bool(sbom.authors)
        has_timestamp = self._is_valid_iso8601(sbom.timestamp)
        has_components = len(sbom.components) > 0
        all_names = has_components and all(bool(c.name.strip()) for c in sbom.components)
        all_versions = has_components and all(bool(c.version.strip()) for c in sbom.components)
        all_suppliers = has_components and all(
            bool(c.supplier.strip() or sbom.document_supplier) for c in sbom.components
        )
        all_unique_ids = has_components and all(
            bool(c.purl or c.cpe) for c in sbom.components
        )
        has_dep_graph = bool(sbom.dependencies)

        checks = {
            "author_of_sbom_data": has_author,
            "timestamp": has_timestamp,
            "supplier_name": all_suppliers,
            "component_name": all_names,
            "component_version": all_versions,
            "other_unique_identifiers": all_unique_ids,
            "dependency_relationship": has_dep_graph,
        }

        missing = [k for k, ok in checks.items() if not ok]
        if missing:
            findings.append(
                SBOMFinding(
                    rule_id="SBOM-NTIA-001",
                    title="NTIA Minimum Elements Non-Compliance",
                    severity="HIGH",
                    category="ntia",
                    component=sbom.document_name,
                    message=f"SBOM fails NTIA Minimum Elements criteria: {', '.join(missing)}.",
                    remediation="Ensure SBOM generator emits supplier, name, version, purl/CPE, dependency graph, author/tool, and ISO-8601 timestamp.",
                    evidence={"missing_elements": missing, "checks": checks},
                )
            )
        return checks

    def _check_component_hashes(
        self, comp: SBOMComponent, comp_label: str, findings: list[SBOMFinding]
    ) -> None:
        if not comp.hashes:
            if self.require_strong_hashes:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-HASH-001",
                        title="Missing Cryptographic Hash on SBOM Component",
                        severity="MEDIUM",
                        category="integrity",
                        component=comp_label,
                        message=f"Component '{comp_label}' provides no cryptographic digest (SHA-256/SHA-512).",
                        remediation="Record SHA-256 or SHA-512 artifact digests during build to prevent silent tampering.",
                        evidence={"ref_id": comp.ref_id},
                    )
                )
            return

        algs = set(comp.hashes.keys())
        has_strong = bool(algs & STRONG_HASH_ALGS)
        weak_present = sorted(algs & WEAK_HASH_ALGS)
        if not has_strong and weak_present:
            findings.append(
                SBOMFinding(
                    rule_id="SBOM-HASH-002",
                    title="Weak Cryptographic Hash Algorithm Only",
                    severity="MEDIUM",
                    category="integrity",
                    component=comp_label,
                    message=f"Component '{comp_label}' only supplies weak hash algorithm(s) {weak_present} without SHA-256+.",
                    remediation="Upgrade component integrity digests to SHA-256 or SHA-512.",
                    evidence={"algorithms": sorted(algs)},
                )
            )

    def _check_component_licenses(
        self, comp: SBOMComponent, comp_label: str, findings: list[SBOMFinding]
    ) -> None:
        if not comp.licenses:
            findings.append(
                SBOMFinding(
                    rule_id="SBOM-LIC-001",
                    title="Missing or Unasserted Open-Source License",
                    severity="MEDIUM",
                    category="license",
                    component=comp_label,
                    message=f"Component '{comp_label}' has no declared/concluded SPDX license.",
                    remediation="Identify and declare a verified SPDX license expression before shipping to production.",
                    evidence={"ref_id": comp.ref_id},
                )
            )
            return

        for expr in comp.licenses:
            # Handle dual-license OR expressions: permitted if ANY branch is not denied
            or_branches = [b.strip() for b in re.split(r"\s+OR\s+", expr, flags=re.IGNORECASE)]
            all_branches_denied = True
            denied_hits: list[str] = []
            weak_hits: list[str] = []

            for branch in or_branches:
                tokens = [
                    t.strip("() ").upper()
                    for t in re.split(r"\s+(?:AND|WITH)\s+", branch, flags=re.IGNORECASE)
                    if t.strip("() ")
                ]
                branch_denied = [t for t in tokens if t in self.denied_licenses]
                if branch_denied:
                    denied_hits.extend(branch_denied)
                else:
                    all_branches_denied = False
                weak_hits.extend(t for t in tokens if t in WEAK_COPYLEFT_LICENSES)

            if all_branches_denied and denied_hits:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-LIC-002",
                        title="Prohibited Strong-Copyleft or Restricted License Detected",
                        severity="HIGH",
                        category="license",
                        component=comp_label,
                        message=f"Component '{comp_label}' uses prohibited license '{expr}' (matched: {sorted(set(denied_hits))}).",
                        remediation="Replace component with a permissively licensed alternative (Apache-2.0/MIT/BSD) or obtain commercial waiver.",
                        evidence={"expression": expr, "matched": sorted(set(denied_hits))},
                    )
                )
            elif weak_hits:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-LIC-003",
                        title="Weak-Copyleft License Requires Legal Review",
                        severity="LOW",
                        category="license",
                        component=comp_label,
                        message=f"Component '{comp_label}' uses weak-copyleft license '{expr}'.",
                        remediation="Verify dynamic-linking and notice obligations for LGPL/MPL/EPL dependencies.",
                        evidence={"expression": expr, "matched": sorted(set(weak_hits))},
                    )
                )

    def _analyze_dependency_graph(
        self, sbom: NormalizedSBOM, findings: list[SBOMFinding]
    ) -> dict[str, Any]:
        component_refs = {c.ref_id for c in sbom.components}
        deps = sbom.dependencies

        # BFS depth from root_ref
        depths: dict[str, int] = {}
        root = sbom.root_ref
        if root and root in deps:
            queue: deque[tuple[str, int]] = deque([(root, 0)])
            depths[root] = 0
            while queue:
                node, dist = queue.popleft()
                for child in deps.get(node, []):
                    if child not in depths:
                        depths[child] = dist + 1
                        queue.append((child, dist + 1))

        # Cycle detection via DFS 3-color traversal
        color: dict[str, int] = {}  # 0 unvisited, 1 visiting, 2 visited
        cycles: list[list[str]] = []

        def dfs(node: str, stack: list[str]) -> None:
            color[node] = 1
            stack.append(node)
            for nxt in deps.get(node, []):
                state = color.get(nxt, 0)
                if state == 1:
                    idx = stack.index(nxt)
                    cycles.append(stack[idx:] + [nxt])
                elif state == 0 and nxt in deps:
                    dfs(nxt, stack)
            stack.pop()
            color[node] = 2

        for start in deps:
            if color.get(start, 0) == 0:
                dfs(start, [])

        if cycles:
            findings.append(
                SBOMFinding(
                    rule_id="SBOM-GRAPH-001",
                    title="Circular Dependency Detected in SBOM Graph",
                    severity="LOW",
                    category="graph",
                    component=sbom.document_name,
                    message=f"Detected {len(cycles)} circular dependency path(s), e.g. {' -> '.join(cycles[0])}.",
                    remediation="Inspect package build metadata to eliminate cyclic dependency declarations.",
                    evidence={"cycles": cycles[:5]},
                )
            )

        # Orphaned components not referenced in dependency graph when graph exists
        all_targets = {t for children in deps.values() for t in children}
        orphans: list[str] = []
        if deps:
            for ref in sorted(component_refs):
                if ref != root and ref not in all_targets and ref not in deps:
                    orphans.append(ref)
            if orphans:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-GRAPH-002",
                        title="Orphaned Components Disconnected from Dependency Graph",
                        severity="LOW",
                        category="graph",
                        component=sbom.document_name,
                        message=f"{len(orphans)} component(s) are not linked in the SBOM dependency graph: {orphans[:5]}.",
                        remediation="Generate full transitive dependency edges so reachability and blast-radius analysis remain accurate.",
                        evidence={"orphans": orphans[:10]},
                    )
                )

        direct_count = sum(1 for ref, d in depths.items() if d == 1 and ref in component_refs)
        transitive_count = sum(1 for ref, d in depths.items() if d > 1 and ref in component_refs)
        max_depth = max(depths.values()) if depths else 0

        return {
            "total_edges": sum(len(v) for v in deps.values()),
            "direct_dependencies": direct_count,
            "transitive_dependencies": transitive_count,
            "max_depth": max_depth,
            "cycle_count": len(cycles),
            "orphan_count": len(orphans),
        }

    def _evaluate_vex_and_vulnerabilities(
        self,
        *,
        sbom: NormalizedSBOM,
        vex: NormalizedVEX | None,
        advisories: list[dict[str, Any]],
        purl_index: dict[str, SBOMComponent],
        canonical_purl_index: dict[str, SBOMComponent],
        name_version_index: dict[str, SBOMComponent],
        findings: list[SBOMFinding],
    ) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "statements_total": len(vex.statements) if vex else 0,
            "affected": 0,
            "verified_not_affected": 0,
            "rejected_not_affected": 0,
            "fixed_verified": 0,
            "fixed_contradicted": 0,
            "under_investigation": 0,
            "unassessed_advisories": 0,
            "suppressed_cves": [],
        }

        # Map (vuln_id, matched_comp_ref) -> decision so advisories know what VEX addressed
        covered_pairs: dict[tuple[str, str], str] = {}

        if vex is not None:
            if not vex.author:
                findings.append(
                    SBOMFinding(
                        rule_id="SBOM-VEX-000",
                        title="OpenVEX Document Missing Author Identity",
                        severity="MEDIUM",
                        category="vex",
                        component=vex.document_id or "openvex",
                        message="OpenVEX attestation omits required 'author' identity.",
                        remediation="Sign and attribute OpenVEX statements to a verifiable producer/security team.",
                        evidence={"document_id": vex.document_id},
                    )
                )

            for stmt in vex.statements:
                vuln_id = stmt.vulnerability_id or "UNKNOWN-CVE"
                matched_comps = self._match_vex_components(
                    stmt, purl_index, canonical_purl_index, name_version_index
                )
                target_label = (
                    f"{matched_comps[0].name}@{matched_comps[0].version}"
                    if matched_comps
                    else (stmt.subcomponents[0] if stmt.subcomponents else (stmt.products[0] if stmt.products else "unknown"))
                )

                if stmt.status not in VALID_OPENVEX_STATUSES:
                    findings.append(
                        SBOMFinding(
                            rule_id="SBOM-VEX-001",
                            title="Invalid OpenVEX Status Value",
                            severity="HIGH",
                            category="vex",
                            component=target_label,
                            message=f"OpenVEX statement for {vuln_id} uses illegal status '{stmt.status}'.",
                            remediation=f"Use only valid OpenVEX v0.2.0 statuses: {sorted(VALID_OPENVEX_STATUSES)}.",
                            evidence={"vulnerability": vuln_id, "status": stmt.status},
                        )
                    )
                    continue

                if stmt.status == "affected":
                    summary["affected"] += 1
                    for mc in matched_comps:
                        covered_pairs[(vuln_id.upper(), mc.ref_id)] = "affected"
                    # Only block if component is present in SBOM OR statement targets product itself
                    findings.append(
                        SBOMFinding(
                            rule_id="SBOM-VEX-001",
                            title=f"Exploitable Vulnerability Confirmed by OpenVEX ({vuln_id})",
                            severity="CRITICAL",
                            category="vex",
                            component=target_label,
                            message=(
                                f"OpenVEX confirms {vuln_id} is 'affected' on '{target_label}'."
                                + (f" Action: {stmt.action_statement}" if stmt.action_statement else " Missing action_statement!")
                            ),
                            remediation=stmt.action_statement or "Upgrade or patch affected component before release.",
                            evidence={
                                "vulnerability": vuln_id,
                                "status": "affected",
                                "matched_in_sbom": bool(matched_comps),
                                "action_statement": stmt.action_statement,
                            },
                        )
                    )

                elif stmt.status == "not_affected":
                    # Anti-forgery validation: must carry valid OpenVEX justification OR (if component_not_present, verify absent!)
                    just = stmt.justification or ""
                    if just not in VALID_OPENVEX_JUSTIFICATIONS:
                        summary["rejected_not_affected"] += 1
                        findings.append(
                            SBOMFinding(
                                rule_id="SBOM-VEX-002",
                                title=f"Invalid or Missing OpenVEX Justification for 'not_affected' ({vuln_id})",
                                severity="CRITICAL",
                                category="vex",
                                component=target_label,
                                message=(
                                    f"OpenVEX attempts to suppress {vuln_id} on '{target_label}' as 'not_affected' "
                                    f"with invalid/missing justification '{just}'. Gate exemption REJECTED."
                                ),
                                remediation=(
                                    "Provide a valid OpenVEX v0.2.0 justification enum "
                                    f"({', '.join(sorted(VALID_OPENVEX_JUSTIFICATIONS))}) backed by reachability evidence."
                                ),
                                evidence={
                                    "vulnerability": vuln_id,
                                    "justification": stmt.justification,
                                    "impact_statement": stmt.impact_statement,
                                },
                            )
                        )
                    elif just == "component_not_present" and matched_comps:
                        summary["rejected_not_affected"] += 1
                        findings.append(
                            SBOMFinding(
                                rule_id="SBOM-VEX-002",
                                title=f"Contradictory OpenVEX 'component_not_present' Claim ({vuln_id})",
                                severity="CRITICAL",
                                category="vex",
                                component=target_label,
                                message=(
                                    f"OpenVEX claims 'component_not_present' for {vuln_id}, but '{target_label}' "
                                    "IS present in the SBOM. Gate exemption REJECTED."
                                ),
                                remediation="Audit actual build artifacts or supply an accurate reachability justification.",
                                evidence={"vulnerability": vuln_id, "matched_component": target_label},
                            )
                        )
                    else:
                        summary["verified_not_affected"] += 1
                        summary["suppressed_cves"].append(vuln_id)
                        for mc in matched_comps:
                            covered_pairs[(vuln_id.upper(), mc.ref_id)] = "not_affected"

                elif stmt.status == "fixed":
                    if matched_comps:
                        summary["fixed_contradicted"] += 1
                        for mc in matched_comps:
                            covered_pairs[(vuln_id.upper(), mc.ref_id)] = "fixed_contradicted"
                        findings.append(
                            SBOMFinding(
                                rule_id="SBOM-VEX-003",
                                title=f"OpenVEX 'fixed' Claim Contradicted by SBOM Artifact ({vuln_id})",
                                severity="HIGH",
                                category="vex",
                                component=target_label,
                                message=(
                                    f"OpenVEX declares {vuln_id} as 'fixed', yet the referenced vulnerable "
                                    f"component '{target_label}' still exists in the audited SBOM."
                                ),
                                remediation="Rebuild artifact with the patched dependency version and regenerate SBOM.",
                                evidence={"vulnerability": vuln_id, "component": target_label},
                            )
                        )
                    else:
                        summary["fixed_verified"] += 1
                        summary["suppressed_cves"].append(vuln_id)

                elif stmt.status == "under_investigation":
                    summary["under_investigation"] += 1
                    for mc in matched_comps:
                        covered_pairs[(vuln_id.upper(), mc.ref_id)] = "under_investigation"
                    age_days = self._days_since(stmt.timestamp or vex.timestamp)
                    sla_breached = age_days is not None and age_days > self.under_investigation_sla_days
                    findings.append(
                        SBOMFinding(
                            rule_id="SBOM-VEX-004",
                            title=(
                                f"Stale OpenVEX Investigation Exceeded SLA ({vuln_id})"
                                if sla_breached
                                else f"Vulnerability Under Investigation in OpenVEX ({vuln_id})"
                            ),
                            severity="HIGH" if sla_breached else "MEDIUM",
                            category="vex",
                            component=target_label,
                            message=(
                                f"{vuln_id} on '{target_label}' remains 'under_investigation' for {age_days} days "
                                f"(SLA={self.under_investigation_sla_days}d)."
                                if sla_breached
                                else f"{vuln_id} on '{target_label}' is marked 'under_investigation'; triage required."
                            ),
                            remediation="Complete reachability triage and update OpenVEX statement to 'affected', 'fixed', or justified 'not_affected'.",
                            evidence={"vulnerability": vuln_id, "age_days": age_days},
                        )
                    )

        # Evaluate CycloneDX embedded vulnerabilities + external advisories not suppressed by valid VEX
        all_advisories = list(advisories)
        for cdx_v in sbom.embedded_vulnerabilities:
            vid = str(cdx_v.get("id") or "")
            sev = "HIGH"
            for rating in cdx_v.get("ratings") or []:
                if isinstance(rating, dict) and rating.get("severity"):
                    sev = str(rating["severity"]).upper()
                    break
            for aff in cdx_v.get("affects") or []:
                if isinstance(aff, dict) and aff.get("ref"):
                    all_advisories.append(
                        {"id": vid, "severity": sev, "ref": str(aff["ref"])}
                    )

        for adv in all_advisories:
            vid = str(adv.get("id") or adv.get("cve") or "UNKNOWN-CVE")
            adv_sev = str(adv.get("severity") or "HIGH").upper()
            if adv_sev not in SEVERITY_ORDER:
                adv_sev = "HIGH"
            matched = self._match_advisory_component(
                adv, sbom, purl_index, canonical_purl_index, name_version_index
            )
            if not matched:
                continue
            decision = covered_pairs.get((vid.upper(), matched.ref_id))
            if decision in {"not_affected", "affected", "fixed_contradicted", "under_investigation"}:
                continue
            summary["unassessed_advisories"] += 1
            findings.append(
                SBOMFinding(
                    rule_id="SBOM-VEX-005",
                    title=f"Unassessed Vulnerability Without Valid OpenVEX Triage ({vid})",
                    severity=adv_sev,
                    category="vulnerability",
                    component=f"{matched.name}@{matched.version}",
                    message=f"Component '{matched.name}@{matched.version}' matches vulnerability {vid} ({adv_sev}) with no valid OpenVEX exemption.",
                    remediation="Patch dependency to a fixed version or emit a signed OpenVEX statement with reachability justification.",
                    evidence={"vulnerability": vid, "purl": matched.purl, "severity": adv_sev},
                )
            )

        return summary

    def _match_vex_components(
        self,
        stmt: VEXStatement,
        purl_index: dict[str, SBOMComponent],
        canonical_purl_index: dict[str, SBOMComponent],
        name_version_index: dict[str, SBOMComponent],
    ) -> list[SBOMComponent]:
        matched: list[SBOMComponent] = []
        seen_refs: set[str] = set()
        candidates = [*stmt.subcomponents, *stmt.products]
        for ident in candidates:
            comp = self._lookup_component(ident, purl_index, canonical_purl_index, name_version_index)
            if comp and comp.ref_id not in seen_refs:
                seen_refs.add(comp.ref_id)
                matched.append(comp)
        return matched

    def _match_advisory_component(
        self,
        adv: dict[str, Any],
        sbom: NormalizedSBOM,
        purl_index: dict[str, SBOMComponent],
        canonical_purl_index: dict[str, SBOMComponent],
        name_version_index: dict[str, SBOMComponent],
    ) -> SBOMComponent | None:
        if adv.get("purl"):
            comp = self._lookup_component(
                str(adv["purl"]), purl_index, canonical_purl_index, name_version_index
            )
            if comp:
                return comp
        if adv.get("ref"):
            ref = str(adv["ref"])
            for c in sbom.components:
                if c.ref_id == ref or c.purl == ref:
                    return c
        if adv.get("name") and adv.get("version"):
            key = f"{str(adv['name']).lower()}@{str(adv['version']).lower()}"
            return name_version_index.get(key)
        return None

    @staticmethod
    def _lookup_component(
        ident: str,
        purl_index: dict[str, SBOMComponent],
        canonical_purl_index: dict[str, SBOMComponent],
        name_version_index: dict[str, SBOMComponent],
    ) -> SBOMComponent | None:
        if ident in purl_index:
            return purl_index[ident]
        if ident.startswith("pkg:"):
            try:
                canon = parse_purl(ident).canonical_no_qualifiers()
                if canon in canonical_purl_index:
                    return canonical_purl_index[canon]
            except ValueError:
                pass
        return name_version_index.get(ident.lower())

    @staticmethod
    def _is_valid_iso8601(ts: str | None) -> bool:
        if not ts:
            return False
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False

    def _days_since(self, ts: str | None) -> int | None:
        if not ts:
            return None
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = self.reference_now - dt
            return max(0, delta.days)
        except ValueError:
            return None

    @staticmethod
    def _compute_score(findings: list[SBOMFinding]) -> tuple[int, str]:
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        score = max(0, 100 - penalty)
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 55:
            grade = "D"
        else:
            grade = "F"
        return score, grade


def audit_sbom_files(
    sbom_path: str | Path,
    *,
    vex_path: str | Path | None = None,
    advisories_path: str | Path | None = None,
    **kwargs: Any,
) -> SBOMVEXAuditReport:
    """Convenience helper to audit SBOM + optional OpenVEX + optional advisories files."""
    sbom = load_sbom_file(sbom_path)
    vex = load_openvex_file(vex_path) if vex_path else None
    advisories: list[dict[str, Any]] | None = None
    if advisories_path:
        raw_adv = json.loads(Path(advisories_path).read_text(encoding="utf-8"))
        advisories = raw_adv if isinstance(raw_adv, list) else raw_adv.get("vulnerabilities", [])
    return SBOMVEXAuditor(**kwargs).audit(
        sbom, vex=vex, advisories=advisories, source_file=str(sbom_path)
    )
