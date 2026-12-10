#!/usr/bin/env python3
"""OASIS SARIF 2.1.0 Multi-Scanner Aggregator & Cryptographic Evidence Chain Verifier.

Zero-dependency Python 3.11+ engine providing:
- Multi-tool OASIS SARIF 2.1.0 parsing, fingerprint deduplication & severity normalization
- Bidirectional SOC 2 Type II <-> ISO/IEC 27001:2022 control crosswalk mapping
- SHA-256 evidence manifest verification & HMAC-SHA256 hash-chain tamper detection
- Continuous Control Monitoring (CCM) freshness TTL, observation-window gap & drift checks
- 15 governance rules (EVD-001 through EVD-015)
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import hmac
import json
import pathlib
from typing import Any

from soc2_control_auditor import (
    ComplianceFinding,
    days_since,
    parse_iso_datetime,
)

# Bidirectional SOC 2 <-> ISO/IEC 27001:2022 Crosswalk Matrix
SOC2_TO_ISO27001_CROSSWALK: dict[str, tuple[str, ...]] = {
    "CC6.1": ("A.5.15", "A.5.18", "A.8.2", "A.8.5"),
    "CC6.2": ("A.5.18", "A.6.5"),
    "CC6.3": ("A.5.18",),
    "CC6.4": ("A.7.2", "A.7.4"),
    "CC6.6": ("A.5.23", "A.8.24"),
    "CC6.7": ("A.8.12", "A.8.24"),
    "CC6.8": ("A.8.7",),
    "CC7.1": ("A.5.7", "A.8.8", "A.8.9"),
    "CC7.2": ("A.8.15", "A.8.16", "A.8.17"),
    "CC7.3": ("A.5.24", "A.5.26"),
    "CC7.4": ("A.5.25", "A.5.26"),
    "CC8.1": ("A.8.25", "A.8.28", "A.8.31", "A.8.32"),
    "CC9.1": ("Clause 6.1.2", "A.5.1"),
    "CC9.2": ("A.5.19", "A.5.21", "A.5.23"),
    "A1.2": ("A.5.30", "A.8.13"),
    "C1.1": ("A.5.12", "A.8.10", "A.8.12"),
    "PI1.4": ("A.8.25", "A.8.26"),
    "P1.1": ("A.5.34",),
}

ISO27001_TO_SOC2_CROSSWALK: dict[str, tuple[str, ...]] = {}
for _soc2_id, _iso_ids in SOC2_TO_ISO27001_CROSSWALK.items():
    for _iso_id in _iso_ids:
        ISO27001_TO_SOC2_CROSSWALK.setdefault(_iso_id, ())
        if _soc2_id not in ISO27001_TO_SOC2_CROSSWALK[_iso_id]:
            ISO27001_TO_SOC2_CROSSWALK[_iso_id] = ISO27001_TO_SOC2_CROSSWALK[_iso_id] + (_soc2_id,)

# Keyword-to-control auto-mapper for SARIF rule tags / ruleIds
SARIF_TAXONOMY_HINTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "crypto": (("CC6.6", "CC6.7"), ("A.8.24",)),
    "tls": (("CC6.6",), ("A.8.24",)),
    "cipher": (("CC6.6",), ("A.8.24",)),
    "secret": (("CC6.1", "CC6.7", "CC8.1"), ("A.8.5", "A.8.24", "A.8.28")),
    "credential": (("CC6.1", "CC6.7"), ("A.8.5", "A.8.24")),
    "auth": (("CC6.1",), ("A.5.15", "A.8.5")),
    "iam": (("CC6.1", "CC6.3"), ("A.5.15", "A.5.18")),
    "cve": (("CC7.1",), ("A.8.8",)),
    "vuln": (("CC7.1",), ("A.8.8",)),
    "injection": (("CC8.1",), ("A.8.25", "A.8.28")),
    "xss": (("CC8.1",), ("A.8.25", "A.8.28")),
    "logging": (("CC7.2",), ("A.8.15", "A.8.16")),
    "s3": (("CC6.6", "C1.1"), ("A.5.23", "A.8.12")),
    "bucket": (("CC6.6", "C1.1"), ("A.5.23", "A.8.12")),
    "drift": (("CC7.1", "CC8.1"), ("A.8.9",)),
    "malware": (("CC6.8",), ("A.8.7",)),
}

EVD_RULE_CATALOG: dict[str, dict[str, str]] = {
    "EVD-001": {
        "control": "SARIF-SCHEMA",
        "title": "OASIS SARIF 2.1.0 Structural Schema Compliance",
        "severity": "HIGH",
        "remediation": "Emit valid OASIS SARIF 2.1.0 JSON containing version='2.1.0', $schema URI, and a non-empty runs array.",
    },
    "EVD-002": {
        "control": "SARIF-PROVENANCE",
        "title": "SARIF Scanner Tool Driver & Version Metadata",
        "severity": "MEDIUM",
        "remediation": "Include tool.driver.name and tool.driver.version in every SARIF run for auditor reproducibility.",
    },
    "EVD-003": {
        "control": "SARIF-FINDINGS",
        "title": "Open Critical/High Security Findings in Aggregated SARIF",
        "severity": "CRITICAL",
        "remediation": "Remediate all error-level (Critical/High) open SARIF findings or obtain time-bound risk exception approvals.",
    },
    "EVD-004": {
        "control": "SARIF-TAXONOMY",
        "title": "Control Taxonomy Cross-Mapping Coverage for SARIF Results",
        "severity": "MEDIUM",
        "remediation": "Tag every scanner rule with SOC 2 TSC or ISO 27001:2022 Annex A control identifiers in rule.properties.tags.",
    },
    "EVD-005": {
        "control": "SARIF-DEDUP",
        "title": "SARIF Result Fingerprinting & Cross-Scanner Deduplication",
        "severity": "LOW",
        "remediation": "Populate partialFingerprints on scanner results so multi-tool pipelines deduplicate findings deterministically.",
    },
    "EVD-006": {
        "control": "SARIF-SUPPRESSION",
        "title": "Suppressed SARIF Findings Justification & Approval Audit",
        "severity": "HIGH",
        "remediation": "Require non-empty justification and approver metadata on every suppressed SARIF finding.",
    },
    "EVD-007": {
        "control": "CHAIN-MANIFEST",
        "title": "Evidence Manifest Completeness (Artifact Path & SHA-256 Digest)",
        "severity": "CRITICAL",
        "remediation": "Record relative artifact path, control_id, collected_at, and 64-hex-char SHA-256 digest for every evidence artifact.",
    },
    "EVD-008": {
        "control": "CHAIN-INTEGRITY",
        "title": "Evidence Artifact SHA-256 Cryptographic Hash Verification",
        "severity": "CRITICAL",
        "remediation": "Investigate post-collection tampering immediately and re-collect evidence from an immutable source pipeline.",
    },
    "EVD-009": {
        "control": "CHAIN-LINKAGE",
        "title": "Append-Only Evidence Hash-Chain Linkage Verification",
        "severity": "CRITICAL",
        "remediation": "Restore sequential prev_hash -> entry_hash linkage; never mutate or reorder historical evidence ledger entries.",
    },
    "EVD-010": {
        "control": "CHAIN-HMAC",
        "title": "Evidence Chain HMAC-SHA256 Authenticity Signature Verification",
        "severity": "CRITICAL",
        "remediation": "Sign every evidence ledger entry with the CI/CCM signing key (HMAC-SHA256) and verify before auditor export.",
    },
    "EVD-011": {
        "control": "CCM-FRESHNESS",
        "title": "Evidence Freshness TTL & Staleness Enforcement",
        "severity": "HIGH",
        "remediation": "Trigger automated evidence re-collection whenever an artifact age exceeds its control max_age_days SLA.",
    },
    "EVD-012": {
        "control": "CCM-TIMESTAMP",
        "title": "Evidence Timestamp Integrity & Future-Date Anomaly Detection",
        "severity": "HIGH",
        "remediation": "Use synchronized UTC ISO-8601 collector timestamps and reject future-dated (> 5 min skew) or unparsed timestamps.",
    },
    "EVD-013": {
        "control": "CCM-PROVENANCE",
        "title": "Evidence Collector Provenance Metadata Completeness",
        "severity": "MEDIUM",
        "remediation": "Attach collector_id, source_system, and environment metadata to every collected evidence entry.",
    },
    "EVD-014": {
        "control": "CCM-WINDOW",
        "title": "SOC 2 Type II Continuous Observation Window Sampling Coverage",
        "severity": "HIGH",
        "remediation": "Eliminate > 30-day blind spots across the Type II observation window via scheduled automated collectors.",
    },
    "EVD-015": {
        "control": "CCM-DRIFT",
        "title": "Continuous Control Baseline vs. Current State Drift Detection",
        "severity": "HIGH",
        "remediation": "Reconcile unauthorized state drift between the approved compliance baseline and latest evidence snapshot.",
    },
}


@dataclasses.dataclass(frozen=True)
class NormalizedSarifResult:
    """Deduplicated, severity-normalized SARIF finding enriched with SOC 2 & ISO 27001 controls."""

    fingerprint: str
    rule_id: str
    tool_name: str
    tool_version: str
    severity: str
    message: str
    artifact_uri: str
    start_line: int
    suppressed: bool
    suppression_justification: str
    soc2_controls: tuple[str, ...]
    iso27001_controls: tuple[str, ...]
    source_tools: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def normalize_sarif_severity(level: str | None, security_severity: float | None = None) -> str:
    """Normalize SARIF level / CVSS security-severity score into CRITICAL/HIGH/MEDIUM/LOW."""
    if security_severity is not None:
        if security_severity >= 9.0:
            return "CRITICAL"
        if security_severity >= 7.0:
            return "HIGH"
        if security_severity >= 4.0:
            return "MEDIUM"
        return "LOW"
    lvl = (level or "warning").lower().strip()
    if lvl == "error":
        return "HIGH"
    if lvl == "warning":
        return "MEDIUM"
    return "LOW"


def map_controls_bidirectional(
    soc2_controls: set[str], iso_controls: set[str]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Expand SOC 2 <-> ISO 27001:2022 control sets using the authoritative crosswalk."""
    expanded_soc2 = set(soc2_controls)
    expanded_iso = set(iso_controls)
    for sc in list(expanded_soc2):
        for mapped_iso in SOC2_TO_ISO27001_CROSSWALK.get(sc, ()):
            expanded_iso.add(mapped_iso)
    for ic in list(expanded_iso):
        for mapped_soc2 in ISO27001_TO_SOC2_CROSSWALK.get(ic, ()):
            expanded_soc2.add(mapped_soc2)
    return tuple(sorted(expanded_soc2)), tuple(sorted(expanded_iso))


def compute_file_sha256(path: str | pathlib.Path) -> str:
    """Stream-hash a file using SHA-256 (stdlib hashlib)."""
    hasher = hashlib.sha256()
    with pathlib.Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_entry_hash(entry: dict[str, Any], prev_hash: str) -> str:
    """Deterministically hash an evidence ledger entry chained to prev_hash."""
    canonical_payload = {
        "entry_id": entry.get("entry_id", ""),
        "control_id": entry.get("control_id", ""),
        "artifact_path": entry.get("artifact_path", ""),
        "sha256": entry.get("sha256", ""),
        "collected_at": entry.get("collected_at", ""),
        "collector_id": entry.get("collector_id", ""),
        "source_system": entry.get("source_system", ""),
        "environment": entry.get("environment", ""),
        "prev_hash": prev_hash,
    }
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def sign_entry_hmac(entry_hash: str, secret_key: str) -> str:
    """Compute HMAC-SHA256 authenticity signature over an entry_hash."""
    return hmac.new(
        secret_key.encode("utf-8"), entry_hash.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def build_signed_evidence_chain(
    entries: list[dict[str, Any]], hmac_key: str | None = None
) -> list[dict[str, Any]]:
    """Construct an append-only SHA-256 hash chain (and optional HMAC signatures) for evidence entries."""
    chained: list[dict[str, Any]] = []
    prev_hash = "0" * 64
    for raw in entries:
        entry = dict(raw)
        entry["prev_hash"] = prev_hash
        entry_hash = compute_entry_hash(entry, prev_hash)
        entry["entry_hash"] = entry_hash
        if hmac_key is not None:
            entry["hmac_signature"] = sign_entry_hmac(entry_hash, hmac_key)
        chained.append(entry)
        prev_hash = entry_hash
    return chained


class SarifComplianceAggregator:
    """Aggregates multi-tool SARIF 2.1.0 reports and verifies cryptographic evidence chains."""

    def __init__(self, reference_time: datetime.datetime | None = None) -> None:
        self.reference_time = reference_time or datetime.datetime.now(datetime.timezone.utc)

    def _emit(
        self,
        rule_id: str,
        message: str,
        evidence_path: str,
        metadata: dict[str, Any] | None = None,
    ) -> ComplianceFinding:
        spec = EVD_RULE_CATALOG[rule_id]
        return ComplianceFinding(
            rule_id=rule_id,
            framework="EVIDENCE",
            control_id=spec["control"],
            title=spec["title"],
            severity=spec["severity"],
            message=message,
            evidence_path=evidence_path,
            remediation=spec["remediation"],
            cross_mappings=("CC7.2", "A.8.15"),
            metadata=metadata or {},
        )

    def aggregate_sarif_documents(
        self, documents: list[tuple[str, dict[str, Any]]]
    ) -> tuple[list[NormalizedSarifResult], list[ComplianceFinding]]:
        """Parse, validate, deduplicate, and cross-map multiple SARIF 2.1.0 documents."""
        findings: list[ComplianceFinding] = []
        dedup_map: dict[str, dict[str, Any]] = {}
        missing_fp_count = 0
        unmapped_count = 0
        invalid_suppressions: list[str] = []

        for source_name, doc in documents:
            if (
                not isinstance(doc, dict)
                or doc.get("version") != "2.1.0"
                or not isinstance(doc.get("runs"), list)
                or len(doc.get("runs", [])) == 0
            ):
                findings.append(
                    self._emit(
                        "EVD-001",
                        f"Invalid SARIF 2.1.0 document '{source_name}': requires version='2.1.0' and non-empty runs list.",
                        source_name,
                    )
                )
                continue

            for run_idx, run in enumerate(doc["runs"]):
                driver = (run.get("tool") or {}).get("driver") or {}
                tool_name = str(driver.get("name", "")).strip()
                tool_version = str(driver.get("version", "")).strip()
                if not tool_name or not tool_version:
                    findings.append(
                        self._emit(
                            "EVD-002",
                            f"SARIF run[{run_idx}] in '{source_name}' is missing tool.driver.name or tool.driver.version.",
                            source_name,
                            {"run_index": run_idx},
                        )
                    )
                    tool_name = tool_name or "unknown-tool"
                    tool_version = tool_version or "0.0.0"

                rules_by_id: dict[str, dict[str, Any]] = {}
                for rule in driver.get("rules", []) or []:
                    rid = rule.get("id")
                    if rid:
                        rules_by_id[str(rid)] = rule

                for result in run.get("results", []) or []:
                    rule_id = str(result.get("ruleId", "UNKNOWN-RULE"))
                    msg = str((result.get("message") or {}).get("text", "")).strip()
                    locations = result.get("locations") or []
                    artifact_uri = "unknown"
                    start_line = 1
                    if locations:
                        phys = (locations[0].get("physicalLocation") or {})
                        artifact_uri = str(
                            (phys.get("artifactLocation") or {}).get("uri", "unknown")
                        )
                        start_line = int((phys.get("region") or {}).get("startLine", 1))

                    # Severity normalization
                    rule_meta = rules_by_id.get(rule_id, {})
                    rule_props = rule_meta.get("properties") or {}
                    sec_sev_raw = rule_props.get("security-severity") or (
                        result.get("properties") or {}
                    ).get("security-severity")
                    sec_sev: float | None = None
                    if sec_sev_raw is not None:
                        try:
                            sec_sev = float(sec_sev_raw)
                        except (TypeError, ValueError):
                            sec_sev = None
                    severity = normalize_sarif_severity(result.get("level"), sec_sev)

                    # Fingerprint check & synthetic fallback
                    partial_fps = result.get("partialFingerprints") or {}
                    if partial_fps:
                        fp = str(next(iter(partial_fps.values())))
                    else:
                        missing_fp_count += 1
                        raw_key = f"{rule_id}|{artifact_uri}|{start_line}|{msg}"
                        fp = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]

                    # Suppressions audit
                    suppressions = result.get("suppressions") or []
                    suppressed = len(suppressions) > 0
                    justification = ""
                    if suppressed:
                        justs = [
                            str(s.get("justification", "")).strip() for s in suppressions
                        ]
                        justification = "; ".join(j for j in justs if j)
                        if len(justification) < 8:
                            invalid_suppressions.append(f"{rule_id}@{artifact_uri}:{start_line}")

                    # Control taxonomy mapping
                    soc2_set, iso_set = self._extract_controls(
                        rule_id, msg, rule_props, result.get("properties") or {}
                    )
                    if not soc2_set and not iso_set:
                        unmapped_count += 1

                    if fp in dedup_map:
                        existing = dedup_map[fp]
                        existing["source_tools"].add(tool_name)
                        existing["soc2_controls"].update(soc2_set)
                        existing["iso27001_controls"].update(iso_set)
                        # Keep highest severity
                        rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
                        if rank[severity] > rank[existing["severity"]]:
                            existing["severity"] = severity
                    else:
                        dedup_map[fp] = {
                            "fingerprint": fp,
                            "rule_id": rule_id,
                            "tool_name": tool_name,
                            "tool_version": tool_version,
                            "severity": severity,
                            "message": msg,
                            "artifact_uri": artifact_uri,
                            "start_line": start_line,
                            "suppressed": suppressed,
                            "suppression_justification": justification,
                            "soc2_controls": set(soc2_set),
                            "iso27001_controls": set(iso_set),
                            "source_tools": {tool_name},
                        }

        normalized: list[NormalizedSarifResult] = []
        high_or_crit_open = 0
        for item in dedup_map.values():
            soc2_t, iso_t = map_controls_bidirectional(
                item["soc2_controls"], item["iso27001_controls"]
            )
            rec = NormalizedSarifResult(
                fingerprint=item["fingerprint"],
                rule_id=item["rule_id"],
                tool_name=item["tool_name"],
                tool_version=item["tool_version"],
                severity=item["severity"],
                message=item["message"],
                artifact_uri=item["artifact_uri"],
                start_line=item["start_line"],
                suppressed=item["suppressed"],
                suppression_justification=item["suppression_justification"],
                soc2_controls=soc2_t,
                iso27001_controls=iso_t,
                source_tools=tuple(sorted(item["source_tools"])),
            )
            normalized.append(rec)
            if not rec.suppressed and rec.severity in ("CRITICAL", "HIGH"):
                high_or_crit_open += 1

        if high_or_crit_open > 0:
            findings.append(
                self._emit(
                    "EVD-003",
                    f"{high_or_crit_open} open Critical/High security finding(s) detected across aggregated SARIF runs.",
                    "sarif_aggregated",
                    {"open_critical_high_count": high_or_crit_open},
                )
            )
        if unmapped_count > 0:
            findings.append(
                self._emit(
                    "EVD-004",
                    f"{unmapped_count} SARIF finding(s) lacked explicit or inferred SOC 2 / ISO 27001 control taxonomy tags.",
                    "sarif_aggregated",
                    {"unmapped_count": unmapped_count},
                )
            )
        if missing_fp_count > 0:
            findings.append(
                self._emit(
                    "EVD-005",
                    f"{missing_fp_count} SARIF result(s) lacked partialFingerprints; deterministic fallback hashes were synthesized.",
                    "sarif_aggregated",
                    {"missing_fingerprints": missing_fp_count},
                )
            )
        if invalid_suppressions:
            findings.append(
                self._emit(
                    "EVD-006",
                    f"{len(invalid_suppressions)} suppressed SARIF finding(s) lacked valid justification: {', '.join(invalid_suppressions[:5])}.",
                    "sarif_aggregated",
                    {"invalid_suppressions": invalid_suppressions},
                )
            )

        return normalized, findings

    def _extract_controls(
        self,
        rule_id: str,
        message: str,
        rule_props: dict[str, Any],
        result_props: dict[str, Any],
    ) -> tuple[set[str], set[str]]:
        soc2_set: set[str] = set()
        iso_set: set[str] = set()
        tags: list[str] = []
        for container in (rule_props, result_props):
            raw_tags = container.get("tags") or []
            if isinstance(raw_tags, list):
                tags.extend(str(t) for t in raw_tags)
            for sc in container.get("soc2_controls") or []:
                soc2_set.add(str(sc).strip())
            for ic in container.get("iso27001_controls") or []:
                iso_set.add(str(ic).strip())

        for tag in tags:
            upper = tag.upper().strip()
            if upper.startswith("SOC2:"):
                soc2_set.add(upper.split(":", 1)[1].strip())
            elif upper.startswith("ISO27001:") or upper.startswith("ISO27K:"):
                iso_set.add(upper.split(":", 1)[1].strip())
            elif upper in SOC2_TO_ISO27001_CROSSWALK:
                soc2_set.add(upper)
            elif upper in ISO27001_TO_SOC2_CROSSWALK:
                iso_set.add(upper)

        if not soc2_set and not iso_set:
            haystack = f"{rule_id} {message} {' '.join(tags)}".lower()
            for keyword, (sc_tuple, iso_tuple) in SARIF_TAXONOMY_HINTS.items():
                if keyword in haystack:
                    soc2_set.update(sc_tuple)
                    iso_set.update(iso_tuple)

        return soc2_set, iso_set

    def verify_evidence_manifest(
        self,
        manifest: dict[str, Any],
        base_dir: str | pathlib.Path | None = None,
        hmac_key: str | None = None,
        source_path: str = "evidence_manifest.json",
    ) -> list[ComplianceFinding]:
        """Verify SHA-256 artifact hashes, append-only hash chain, HMAC signatures, TTL freshness, and drift."""
        findings: list[ComplianceFinding] = []
        entries = manifest.get("entries", []) or []
        base_path = pathlib.Path(base_dir) if base_dir is not None else None

        expected_prev = "0" * 64
        valid_timestamps: list[datetime.datetime] = []

        for idx, entry in enumerate(entries):
            entry_id = str(entry.get("entry_id", f"entry-{idx}"))
            art_path = str(entry.get("artifact_path", "")).strip()
            sha_hex = str(entry.get("sha256", "")).strip().lower()
            collected_raw = entry.get("collected_at")

            # EVD-007: Manifest completeness
            if not art_path or len(sha_hex) != 64 or any(c not in "0123456789abcdef" for c in sha_hex):
                findings.append(
                    self._emit(
                        "EVD-007",
                        f"Evidence entry '{entry_id}' missing valid artifact_path or 64-char SHA-256 digest.",
                        source_path,
                        {"entry_id": entry_id},
                    )
                )
            elif base_path is not None:
                # EVD-008: Physical artifact SHA-256 verification
                full_file = base_path / art_path
                if not full_file.exists():
                    findings.append(
                        self._emit(
                            "EVD-008",
                            f"Evidence artifact missing on disk: '{art_path}' for entry '{entry_id}'.",
                            source_path,
                            {"entry_id": entry_id, "artifact_path": art_path},
                        )
                    )
                else:
                    actual_sha = compute_file_sha256(full_file)
                    if actual_sha != sha_hex:
                        findings.append(
                            self._emit(
                                "EVD-008",
                                f"SHA-256 tamper mismatch for '{art_path}' (expected {sha_hex[:12]}..., got {actual_sha[:12]}...).",
                                source_path,
                                {
                                    "entry_id": entry_id,
                                    "expected_sha256": sha_hex,
                                    "actual_sha256": actual_sha,
                                },
                            )
                        )

            # EVD-009: Hash-chain linkage verification
            prev_hash = str(entry.get("prev_hash", ""))
            recorded_entry_hash = str(entry.get("entry_hash", ""))
            recomputed = compute_entry_hash(entry, prev_hash)
            if prev_hash != expected_prev or recorded_entry_hash != recomputed:
                findings.append(
                    self._emit(
                        "EVD-009",
                        f"Evidence hash-chain broken at '{entry_id}': linkage or canonical entry_hash mismatch.",
                        source_path,
                        {
                            "entry_id": entry_id,
                            "expected_prev_hash": expected_prev,
                            "actual_prev_hash": prev_hash,
                        },
                    )
                )
            expected_prev = recorded_entry_hash or recomputed

            # EVD-010: HMAC signature verification
            if hmac_key is not None or "hmac_signature" in entry:
                sig = str(entry.get("hmac_signature", ""))
                if hmac_key is not None:
                    expected_sig = sign_entry_hmac(recorded_entry_hash, hmac_key)
                    if not sig or not hmac.compare_digest(sig, expected_sig):
                        findings.append(
                            self._emit(
                                "EVD-010",
                                f"HMAC-SHA256 signature verification failed for evidence entry '{entry_id}'.",
                                source_path,
                                {"entry_id": entry_id},
                            )
                        )

            # EVD-012: Timestamp integrity & future-date check
            parsed_dt = parse_iso_datetime(collected_raw)
            if parsed_dt is None:
                findings.append(
                    self._emit(
                        "EVD-012",
                        f"Evidence entry '{entry_id}' has missing or unparseable ISO-8601 collected_at timestamp.",
                        source_path,
                        {"entry_id": entry_id, "collected_at": collected_raw},
                    )
                )
            else:
                skew_seconds = (parsed_dt - self.reference_time).total_seconds()
                if skew_seconds > 300.0:
                    findings.append(
                        self._emit(
                            "EVD-012",
                            f"Evidence entry '{entry_id}' is future-dated by {skew_seconds:.0f}s relative to verification clock.",
                            source_path,
                            {"entry_id": entry_id, "future_skew_seconds": skew_seconds},
                        )
                    )
                else:
                    valid_timestamps.append(parsed_dt)
                    # EVD-011: Freshness TTL check
                    max_age = float(entry.get("max_age_days", 90.0))
                    age_days = days_since(collected_raw, self.reference_time)
                    if age_days is not None and age_days > max_age:
                        findings.append(
                            self._emit(
                                "EVD-011",
                                f"Evidence entry '{entry_id}' expired: age {age_days:.1f}d exceeds TTL {max_age:.1f}d.",
                                source_path,
                                {"entry_id": entry_id, "age_days": age_days, "max_age_days": max_age},
                            )
                        )

            # EVD-013: Provenance metadata check
            if (
                not str(entry.get("collector_id", "")).strip()
                or not str(entry.get("source_system", "")).strip()
                or not str(entry.get("environment", "")).strip()
            ):
                findings.append(
                    self._emit(
                        "EVD-013",
                        f"Evidence entry '{entry_id}' is missing collector_id, source_system, or environment provenance.",
                        source_path,
                        {"entry_id": entry_id},
                    )
                )

        # EVD-014: Observation window continuous sampling coverage (> 30d gap)
        window = manifest.get("observation_window") or {}
        win_start = parse_iso_datetime(window.get("start_at"))
        win_end = parse_iso_datetime(window.get("end_at"))
        max_gap_days = float(window.get("max_gap_days", 30.0))
        if win_start and win_end and valid_timestamps:
            ordered = sorted(valid_timestamps)
            check_points = [win_start] + ordered + [win_end]
            worst_gap = 0.0
            for a, b in zip(check_points, check_points[1:]):
                gap = (b - a).total_seconds() / 86400.0
                if gap > worst_gap:
                    worst_gap = gap
            if worst_gap > max_gap_days:
                findings.append(
                    self._emit(
                        "EVD-014",
                        f"Observation window has a {worst_gap:.1f}-day evidence blind spot (exceeds max_gap_days={max_gap_days:.1f}).",
                        source_path,
                        {"max_observed_gap_days": worst_gap, "max_gap_days": max_gap_days},
                    )
                )

        # EVD-015: Baseline vs. current snapshot drift check
        baseline = manifest.get("baseline_snapshot") or {}
        current = manifest.get("current_snapshot") or {}
        if baseline and current:
            drifted_keys = [
                k for k, v in baseline.items() if k in current and current[k] != v
            ]
            if drifted_keys:
                findings.append(
                    self._emit(
                        "EVD-015",
                        f"Continuous control baseline drift detected on {len(drifted_keys)} key(s): {', '.join(sorted(drifted_keys))}.",
                        source_path,
                        {"drifted_keys": sorted(drifted_keys)},
                    )
                )

        return findings
