"""Zero-dependency Automated SOC 2 Type II Evidence Integrity Auditor & SHA-256 Merkle Ledger.

Implements:
  - 20 deterministic evidence integrity & observation-window rules (EVID-001 through EVID-020)
  - Real SHA-256 binary Merkle tree ledger (`compute_merkle_root`, `generate_merkle_proof`,
    `verify_merkle_proof`, `verify_merkle_bundle`)
  - Deterministic CPA stratified sampling (`stratified_cpa_sample`)
  - Regex secret & PII leakage detector across exported evidence payloads

Aligned with:
  - LS-87 ($599 Enterprise 100-Seat DevSecOps Ultimate Suite)
  - tool_200 (Evidence Integrity & Merkle Bundle Verifier)

Python 3.11+ standard library only. Zero third-party dependencies.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Sequence

from soc2_tsc_control_auditor import AuditFinding, RuleSpec

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SECRET_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt_bearer", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("us_ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
)

EVID_RULES: dict[str, RuleSpec] = {
    "EVID-001": RuleSpec(
        rule_id="EVID-001",
        severity="critical",
        tsc_criteria="CC7.2, IPE",
        domain="Cryptographic Integrity",
        title="Every evidence artifact must carry a valid SHA-256 digest matching its canonical payload",
        remediation="Compute canonical UTF-8 JSON SHA-256 digests at harvest time and reject any artifact whose payload fails digest verification.",
    ),
    "EVID-002": RuleSpec(
        rule_id="EVID-002",
        severity="critical",
        tsc_criteria="CC7.2, IPE",
        domain="Cryptographic Integrity",
        title="Evidence bundle Merkle root must cryptographically match the ordered artifact leaf digests",
        remediation="Seal every CPA bundle with a SHA-256 binary Merkle root over sorted artifact digests and verify inclusion proofs before export.",
    ),
    "EVID-003": RuleSpec(
        rule_id="EVID-003",
        severity="high",
        tsc_criteria="CC7.2, IPE",
        domain="Temporal Integrity",
        title="Evidence timestamps must be UTC ISO-8601 monotonic with RFC 3161 TSA verification",
        remediation="Stamp each Merkle root against an RFC 3161 Time Stamping Authority and enforce strictly non-decreasing UTC timestamps.",
    ),
    "EVID-004": RuleSpec(
        rule_id="EVID-004",
        severity="high",
        tsc_criteria="Type II Window",
        domain="Observation Window Continuity",
        title="Observation window must achieve full period coverage with zero dark-period sampling gaps > 30 days",
        remediation="Schedule continuous daily/weekly automated harvesters with dead-man alerting so no control experiences a > 30-day gap.",
    ),
    "EVID-005": RuleSpec(
        rule_id="EVID-005",
        severity="high",
        tsc_criteria="Type II Window",
        domain="Freshness & Cadence",
        title="Evidence artifacts must remain within their configured freshness TTL",
        remediation="Trigger automated re-collection before artifact TTL expiration and escalate stale collector jobs as P2 operational alerts.",
    ),
    "EVID-006": RuleSpec(
        rule_id="EVID-006",
        severity="high",
        tsc_criteria="IPE Completeness",
        domain="Population Reconciliation",
        title="HR, PR/deployment, and ticket populations must reconcile 100% against system-of-record totals",
        remediation="Export full population counts and hash checksums directly from HRIS, Git, and ITSM APIs and reconcile before CPA sampling.",
    ),
    "EVID-007": RuleSpec(
        rule_id="EVID-007",
        severity="medium",
        tsc_criteria="AICPA Sampling",
        domain="CPA Stratified Sampling",
        title="Stratified CPA sample sizes must meet AICPA thresholds and span all quarters in the audit window",
        remediation="Use deterministic seeded stratified sampling covering all observation quarters and meeting AICPA population-to-sample minimums.",
    ),
    "EVID-008": RuleSpec(
        rule_id="EVID-008",
        severity="critical",
        tsc_criteria="C1.1, P4.1",
        domain="Data Sanitization",
        title="Exported evidence bundles must contain zero plaintext secrets, private keys, or unredacted PII",
        remediation="Run deterministic DLP/secret scrubbers before hashing and sealing artifacts so credentials and SSNs never enter CPA workpapers.",
    ),
    "EVID-009": RuleSpec(
        rule_id="EVID-009",
        severity="high",
        tsc_criteria="CC7.2, C1.2",
        domain="Immutability & Retention",
        title="Evidence vault must enforce WORM/Object Lock immutability with >= 7-year (2555-day) retention",
        remediation="Store sealed bundles in WORM-locked buckets (e.g., S3 Object Lock COMPLIANCE mode) with a minimum 2555-day retention policy.",
    ),
    "EVID-010": RuleSpec(
        rule_id="EVID-010",
        severity="high",
        tsc_criteria="CC6.3",
        domain="Collector Least Privilege",
        title="Automated evidence collectors must operate strictly with read-only API scopes and zero write rights",
        remediation="Bind compliance collectors to dedicated read-only IAM/OIDC roles and block any token carrying write, admin, or mutate scopes.",
    ),
    "EVID-011": RuleSpec(
        rule_id="EVID-011",
        severity="medium",
        tsc_criteria="CC4.2",
        domain="Exception Governance",
        title="Control exceptions must link to remediation tickets and signed compensating controls",
        remediation="Require every deviation to reference a Jira/Linear remediation ticket, root-cause summary, and CISO/owner-signed compensating control.",
    ),
    "EVID-012": RuleSpec(
        rule_id="EVID-012",
        severity="high",
        tsc_criteria="IPE Accuracy",
        domain="Manifest Schema",
        title="Immutable auditor bundle manifest must include valid schema metadata, period bounds, and exact counts",
        remediation="Validate bundle manifests against the strict CPA schema verifying entity ID, observation start/end dates, scope, and artifact counts.",
    ),
    "EVID-013": RuleSpec(
        rule_id="EVID-013",
        severity="medium",
        tsc_criteria="CC6.1, C1.1",
        domain="Auditor Delivery",
        title="CPA auditor bundle delivery must be signed and served via read-only time-bounded access",
        remediation="Deliver evidence via cryptographically signed read-only auditor bundles with time-limited, MFA-gated CPA portal credentials.",
    ),
    "EVID-014": RuleSpec(
        rule_id="EVID-014",
        severity="high",
        tsc_criteria="IPE Provenance",
        domain="Collector Provenance",
        title="Every evidence item must record source system, extraction query/API, and collector identity",
        remediation="Attach immutable provenance metadata (source_system, collector_query, collected_by) to every harvested evidence object.",
    ),
    "EVID-015": RuleSpec(
        rule_id="EVID-015",
        severity="high",
        tsc_criteria="IPE Parameters",
        domain="Query Parameter Integrity",
        title="IPE extraction queries must log explicit parameters matching the Type II observation window",
        remediation="Persist exact query filters, timezone parameters, and observation window boundaries alongside every population export.",
    ),
    "EVID-016": RuleSpec(
        rule_id="EVID-016",
        severity="medium",
        tsc_criteria="CC7.2",
        domain="Temporal Integrity",
        title="Collector hosts and source systems must maintain NTP/chrony UTC sync within <= 1000 ms drift",
        remediation="Enforce authenticated NTP/chrony synchronization across all collector runners and alert when clock drift exceeds 1000 ms.",
    ),
    "EVID-017": RuleSpec(
        rule_id="EVID-017",
        severity="medium",
        tsc_criteria="IPE Completeness",
        domain="Deterministic Ordering",
        title="Artifact IDs must be unique and deterministically sorted before Merkle root sealing",
        remediation="Reject duplicate artifact IDs and sort artifacts lexicographically by artifact_id prior to computing the Merkle ledger root.",
    ),
    "EVID-018": RuleSpec(
        rule_id="EVID-018",
        severity="high",
        tsc_criteria="TSC Coverage",
        domain="Control-to-Evidence Mapping",
        title="Every in-scope AICPA TSC criterion must map to at least one verified evidence artifact",
        remediation="Cross-check declared audit scope criteria against harvested evidence mappings and block export if any criterion lacks proof.",
    ),
    "EVID-019": RuleSpec(
        rule_id="EVID-019",
        severity="medium",
        tsc_criteria="CC9.2",
        domain="Subservice Continuity",
        title="Subservice vendor SOC 2 reports and bridge letters must span the full window with zero gap days",
        remediation="Track vendor report end dates and request bridge letters 30 days prior to expiration to guarantee 0-day subservice coverage gaps.",
    ),
    "EVID-020": RuleSpec(
        rule_id="EVID-020",
        severity="low",
        tsc_criteria="Workpaper Hygiene",
        domain="Metadata Normalization",
        title="Evidence artifacts must carry normalized control IDs, environment tags, and CPA narratives",
        remediation="Populate control_id, environment, and description fields on every artifact for frictionless CPA workpaper cross-referencing.",
    ),
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible Python structure deterministically to UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Compute lowercase 64-character hex SHA-256 digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_artifact_digest(payload: Any) -> str:
    """Compute canonical SHA-256 hex digest of an evidence payload."""
    return sha256_hex(canonical_json_bytes(payload))


def _hash_leaf(digest_hex: str) -> str:
    return hashlib.sha256(b"\x00" + digest_hex.encode("ascii")).hexdigest()


def _hash_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + left_hex.encode("ascii") + right_hex.encode("ascii")).hexdigest()


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute a domain-separated SHA-256 binary Merkle root over leaf hex digests.

    Raises ValueError if leaf_hashes is empty or contains non-64-hex digests.
    Odd-length tree levels duplicate the final node, matching standard RFC 6962-style
    balanced binary sealing semantics.
    """
    if not leaf_hashes:
        raise ValueError("Cannot compute Merkle root of an empty leaf list.")
    level: list[str] = []
    for h in leaf_hashes:
        if not isinstance(h, str) or not HEX64_RE.match(h):
            raise ValueError(f"Invalid SHA-256 hex leaf digest: {h!r}")
        level.append(_hash_leaf(h))

    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        level = next_level
    return level[0]


def generate_merkle_proof(leaf_hashes: Sequence[str], target_index: int) -> list[dict[str, str]]:
    """Generate a Merkle inclusion proof (sibling hashes + side 'left'|'right') for target_index."""
    if not leaf_hashes:
        raise ValueError("Cannot generate proof for an empty leaf list.")
    if target_index < 0 or target_index >= len(leaf_hashes):
        raise IndexError(f"target_index {target_index} out of range for {len(leaf_hashes)} leaves.")

    level = [_hash_leaf(h) for h in leaf_hashes]
    proof: list[dict[str, str]] = []
    idx = target_index

    while len(level) > 1:
        is_right = idx % 2 == 1
        sibling_idx = idx - 1 if is_right else (idx + 1 if idx + 1 < len(level) else idx)
        proof.append(
            {
                "position": "left" if is_right else "right",
                "hash": level[sibling_idx],
            }
        )
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_node(left, right))
        level = next_level
        idx //= 2
    return proof


def verify_merkle_proof(
    leaf_digest: str,
    proof: Sequence[dict[str, str]],
    expected_root: str,
) -> bool:
    """Verify a Merkle inclusion proof for a single leaf SHA-256 digest."""
    if not isinstance(leaf_digest, str) or not HEX64_RE.match(leaf_digest):
        return False
    if not isinstance(expected_root, str) or not HEX64_RE.match(expected_root):
        return False

    current = _hash_leaf(leaf_digest)
    for step in proof:
        pos = step.get("position")
        sibling = step.get("hash", "")
        if not isinstance(sibling, str) or not HEX64_RE.match(sibling):
            return False
        if pos == "left":
            current = _hash_node(sibling, current)
        elif pos == "right":
            current = _hash_node(current, sibling)
        else:
            return False
    return current == expected_root


def verify_merkle_bundle(bundle: dict[str, Any]) -> tuple[bool, str, str]:
    """Verify every artifact digest and the overall Merkle root of an evidence bundle.

    Returns (is_valid, computed_root_or_empty, diagnostic_message).
    """
    artifacts = bundle.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return False, "", "Bundle contains no artifacts."

    declared_root = str(bundle.get("merkle_root", ""))
    leaf_digests: list[str] = []
    for idx, art in enumerate(artifacts):
        if not isinstance(art, dict):
            return False, "", f"Artifact at index {idx} is not a JSON object."
        digest = str(art.get("sha256", ""))
        if not HEX64_RE.match(digest):
            return False, "", f"Artifact {art.get('artifact_id', idx)} has invalid SHA-256 digest."
        if "payload" in art:
            expected = compute_artifact_digest(art["payload"])
            if expected != digest:
                return (
                    False,
                    "",
                    f"Artifact {art.get('artifact_id', idx)} digest mismatch: declared={digest}, computed={expected}.",
                )
        leaf_digests.append(digest)

    computed_root = compute_merkle_root(leaf_digests)
    if not HEX64_RE.match(declared_root) or computed_root != declared_root:
        return (
            False,
            computed_root,
            f"Merkle root mismatch: declared={declared_root!r}, computed={computed_root!r}.",
        )
    return True, computed_root, "Merkle bundle cryptographically verified."


def required_aicpa_sample_size(population_size: int) -> int:
    """Return standard AICPA attribute-sampling minimum sample size for a population."""
    if population_size <= 0:
        return 0
    if population_size <= 5:
        return population_size
    if population_size <= 50:
        return min(population_size, 10)
    if population_size <= 250:
        return 15
    return 25


def stratified_cpa_sample(
    population_ids: Sequence[str],
    sample_size: int,
    seed: str,
    strata_map: dict[str, str] | None = None,
) -> list[str]:
    """Deterministically generate a reproducible stratified CPA sample using SHA-256 keying."""
    unique_ids = sorted(set(population_ids))
    if sample_size <= 0 or not unique_ids:
        return []
    target = min(sample_size, len(unique_ids))

    def key_fn(item_id: str) -> str:
        return sha256_hex(f"{seed}:{item_id}")

    if not strata_map:
        return sorted(unique_ids, key=key_fn)[:target]

    buckets: dict[str, list[str]] = {}
    for item_id in unique_ids:
        stratum = strata_map.get(item_id, "default")
        buckets.setdefault(stratum, []).append(item_id)

    for stratum in buckets:
        buckets[stratum].sort(key=key_fn)

    selected: list[str] = []
    strata_names = sorted(buckets.keys())
    cursor = {s: 0 for s in strata_names}
    while len(selected) < target:
        progressed = False
        for s in strata_names:
            if len(selected) >= target:
                break
            idx = cursor[s]
            if idx < len(buckets[s]):
                selected.append(buckets[s][idx])
                cursor[s] = idx + 1
                progressed = True
        if not progressed:
            break
    return selected


def scan_for_secrets_and_pii(obj: Any) -> list[str]:
    """Scan serialized evidence content for plaintext secrets or sensitive PII patterns."""
    text = json.dumps(obj, sort_keys=True, ensure_ascii=False)
    hits: list[str] = []
    for label, pattern in SECRET_PII_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def _parse_utc_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return default


def _as_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    return default


class AuditEvidenceCollectorAuditor:
    """Evaluates an automated SOC 2 Type II evidence bundle against EVID-001..EVID-020."""

    def __init__(self, rules: dict[str, RuleSpec] | None = None) -> None:
        self.rules = rules or EVID_RULES

    def _emit(
        self,
        findings: list[AuditFinding],
        rule_id: str,
        message: str,
        file_path: str,
        field_path: str,
    ) -> None:
        spec = self.rules[rule_id]
        findings.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                tsc_criteria=spec.tsc_criteria,
                domain=spec.domain,
                title=spec.title,
                message=message,
                file_path=file_path,
                field_path=field_path,
                remediation=spec.remediation,
            )
        )

    def audit(
        self,
        evidence_bundle: dict[str, Any],
        file_path: str = "<evidence_bundle>",
    ) -> list[AuditFinding]:
        """Run all 20 deterministic evidence integrity and observation-window rules."""
        findings: list[AuditFinding] = []
        bundle = _as_dict(evidence_bundle)
        artifacts = bundle.get("artifacts")
        art_list: list[dict[str, Any]] = (
            [a for a in artifacts if isinstance(a, dict)] if isinstance(artifacts, list) else []
        )

        # EVID-001: SHA-256 digest match on every artifact
        digest_errors: list[str] = []
        valid_digests: list[str] = []
        if not art_list:
            digest_errors.append("no artifacts present in bundle")
        for idx, art in enumerate(art_list):
            art_id = str(art.get("artifact_id", f"index_{idx}"))
            digest = str(art.get("sha256", ""))
            if not HEX64_RE.match(digest):
                digest_errors.append(f"{art_id}: invalid sha256 format")
                continue
            if "payload" in art:
                computed = compute_artifact_digest(art["payload"])
                if computed != digest:
                    digest_errors.append(f"{art_id}: digest mismatch")
                    continue
            valid_digests.append(digest)
        if digest_errors:
            self._emit(
                findings,
                "EVID-001",
                f"SHA-256 artifact integrity failure ({len(digest_errors)}): {'; '.join(digest_errors[:3])}.",
                file_path,
                "evidence.artifacts[*].sha256",
            )

        # EVID-002: Merkle root verification
        declared_root = str(bundle.get("merkle_root", ""))
        merkle_ok = False
        if valid_digests and len(valid_digests) == len(art_list) and HEX64_RE.match(declared_root):
            computed_root = compute_merkle_root(valid_digests)
            merkle_ok = computed_root == declared_root
        if not merkle_ok:
            self._emit(
                findings,
                "EVID-002",
                f"Merkle root verification failed for declared merkle_root={declared_root!r}.",
                file_path,
                "evidence.merkle_root",
            )

        # EVID-003: RFC 3161 & UTC monotonic timestamp integrity
        ts_cfg = _as_dict(bundle.get("timestamping"))
        rfc3161_ok = ts_cfg.get("rfc3161_timestamp_verified") is True
        parsed_times: list[datetime] = []
        ts_invalid = False
        for art in art_list:
            dt = _parse_utc_iso(art.get("collected_at"))
            if dt is None:
                ts_invalid = True
                break
            parsed_times.append(dt)
        monotonic = all(
            parsed_times[i] <= parsed_times[i + 1] for i in range(len(parsed_times) - 1)
        )
        if not (rfc3161_ok and not ts_invalid and bool(parsed_times) and monotonic):
            self._emit(
                findings,
                "EVID-003",
                (
                    f"Temporal integrity failure: rfc3161_verified={rfc3161_ok}, "
                    f"timestamps_valid={not ts_invalid and bool(parsed_times)}, monotonic={monotonic}."
                ),
                file_path,
                "evidence.timestamping",
            )

        # EVID-004: Observation-window continuity (zero dark-period gaps > 30d)
        win = _as_dict(bundle.get("observation_window"))
        req_days = _as_int(win.get("required_window_days"), 365)
        cov_days = _as_int(win.get("window_coverage_days"), 0)
        max_gap = _as_int(win.get("max_gap_days"), 999)
        if parsed_times and len(parsed_times) >= 2:
            computed_gap = max(
                int((parsed_times[i + 1] - parsed_times[i]).total_seconds() // 86400)
                for i in range(len(parsed_times) - 1)
            )
            max_gap = max(max_gap, computed_gap)
        if cov_days < req_days or max_gap > 30:
            self._emit(
                findings,
                "EVID-004",
                (
                    f"Observation window continuity gap: coverage_days={cov_days} "
                    f"(required={req_days}), max_gap_days={max_gap} (max=30)."
                ),
                file_path,
                "evidence.observation_window",
            )

        # EVID-005: Evidence freshness TTL
        stale_items: list[str] = []
        for idx, art in enumerate(art_list):
            age_h = _as_float(art.get("age_hours"), 99999.0)
            ttl_h = _as_float(art.get("ttl_hours"), 0.0)
            if ttl_h <= 0.0 or age_h > ttl_h:
                stale_items.append(str(art.get("artifact_id", f"index_{idx}")))
        if stale_items or not art_list:
            self._emit(
                findings,
                "EVID-005",
                f"Stale evidence artifacts exceeding TTL: {', '.join(stale_items[:5]) or 'none present'}.",
                file_path,
                "evidence.artifacts[*].age_hours",
            )

        # EVID-006: HR / PR / ticket population completeness reconciliation (100%)
        pops = _as_dict(bundle.get("populations"))
        required_pops = ("hr_terminations", "git_prs", "change_tickets")
        pop_errors: list[str] = []
        for pname in required_pops:
            p = _as_dict(pops.get(pname))
            rec = _as_int(p.get("system_of_record_count"), -1)
            exp = _as_int(p.get("exported_count"), -2)
            h_ok = p.get("population_hash_verified") is True
            if rec < 0 or exp != rec or not h_ok:
                pop_errors.append(f"{pname}(sor={rec},exported={exp},hash_ok={h_ok})")
        if pop_errors:
            self._emit(
                findings,
                "EVID-006",
                f"Population completeness reconciliation failed: {', '.join(pop_errors)}.",
                file_path,
                "evidence.populations",
            )

        # EVID-007: Stratified CPA sample coverage & AICPA thresholds
        samp = _as_dict(bundle.get("cpa_sampling"))
        pop_n = _as_int(samp.get("population_size"), 0)
        samp_n = _as_int(samp.get("sample_size"), 0)
        min_req = required_aicpa_sample_size(pop_n)
        q_cov = _as_int(samp.get("quarters_covered"), 0)
        q_exp = _as_int(samp.get("expected_quarters"), 4)
        strat = samp.get("stratified_seed_recorded") is True
        if pop_n <= 0 or samp_n < min_req or q_cov < q_exp or not strat:
            self._emit(
                findings,
                "EVID-007",
                (
                    f"CPA stratified sampling gap: population={pop_n}, sample={samp_n} "
                    f"(min={min_req}), quarters={q_cov}/{q_exp}, seed_recorded={strat}."
                ),
                file_path,
                "evidence.cpa_sampling",
            )

        # EVID-008: Zero plaintext secrets/PII inside exported evidence artifacts
        san = _as_dict(bundle.get("sanitization"))
        redaction_flag = san.get("secret_redaction_verified") is True
        live_hits = scan_for_secrets_and_pii(art_list)
        if not redaction_flag or live_hits:
            self._emit(
                findings,
                "EVID-008",
                (
                    f"Secret/PII exposure in evidence bundle: secret_redaction_verified={redaction_flag}, "
                    f"detected_patterns={live_hits}."
                ),
                file_path,
                "evidence.artifacts[*].payload",
            )

        # EVID-009: WORM / Object Lock retention >= 7 years (2555 days)
        stor = _as_dict(bundle.get("storage"))
        worm_on = stor.get("worm_object_lock_enabled") is True
        lock_mode = str(stor.get("object_lock_mode", "")).upper()
        ret_days = _as_int(stor.get("retention_days"), 0)
        if not (worm_on and lock_mode in ("COMPLIANCE", "GOVERNANCE") and ret_days >= 2555):
            self._emit(
                findings,
                "EVID-009",
                (
                    f"Immutable archive failure: worm_object_lock_enabled={worm_on}, "
                    f"mode={lock_mode!r}, retention_days={ret_days} (min=2555)."
                ),
                file_path,
                "evidence.storage",
            )

        # EVID-010: Collector API read-only scope check
        coll = _as_dict(bundle.get("collector"))
        ro_only = coll.get("read_only_scoped") is True
        write_scopes = _as_int(coll.get("write_scopes_detected"), 1)
        if not ro_only or write_scopes > 0:
            self._emit(
                findings,
                "EVID-010",
                (
                    f"Over-privileged evidence collector: read_only_scoped={ro_only}, "
                    f"write_scopes_detected={write_scopes}."
                ),
                file_path,
                "evidence.collector",
            )

        # EVID-011: Control-exception ticket linkage & compensating control sign-off
        exc = _as_dict(bundle.get("exceptions"))
        unlinked_exc = _as_int(exc.get("unlinked_exceptions"), 1)
        unsigned_comp = _as_int(exc.get("unsigned_compensating_controls"), 1)
        if unlinked_exc > 0 or unsigned_comp > 0:
            self._emit(
                findings,
                "EVID-011",
                (
                    f"Control exception governance gap: unlinked_exceptions={unlinked_exc}, "
                    f"unsigned_compensating_controls={unsigned_comp}."
                ),
                file_path,
                "evidence.exceptions",
            )

        # EVID-012: Immutable manifest schema validation
        man = _as_dict(bundle.get("manifest"))
        schema_ver = str(man.get("schema_version", ""))
        entity_id = str(man.get("entity_id", ""))
        start_dt = _parse_utc_iso(man.get("period_start"))
        end_dt = _parse_utc_iso(man.get("period_end"))
        decl_count = _as_int(man.get("artifact_count"), -1)
        tsc_scope = man.get("tsc_scope")
        scope_ok = isinstance(tsc_scope, list) and len(tsc_scope) > 0
        if not (
            schema_ver
            and entity_id
            and start_dt is not None
            and end_dt is not None
            and start_dt < end_dt
            and decl_count == len(art_list)
            and scope_ok
        ):
            self._emit(
                findings,
                "EVID-012",
                (
                    f"Manifest schema invalid: schema_version={schema_ver!r}, entity_id={entity_id!r}, "
                    f"declared_count={decl_count}, actual_count={len(art_list)}."
                ),
                file_path,
                "evidence.manifest",
            )

        # EVID-013: Auditor read-only bundle export & signing
        deliv = _as_dict(bundle.get("auditor_delivery"))
        ro_portal = deliv.get("auditor_portal_read_only") is True
        bundle_sig = deliv.get("bundle_signed") is True
        time_limited = deliv.get("time_limited_access") is True
        if not (ro_portal and bundle_sig and time_limited):
            self._emit(
                findings,
                "EVID-013",
                (
                    f"CPA delivery posture gap: read_only_portal={ro_portal}, "
                    f"bundle_signed={bundle_sig}, time_limited_access={time_limited}."
                ),
                file_path,
                "evidence.auditor_delivery",
            )

        # EVID-014: Collector provenance on every artifact (IPE)
        missing_prov = [
            str(a.get("artifact_id", idx))
            for idx, a in enumerate(art_list)
            if not (a.get("source_system") and a.get("collector_query") and a.get("collected_by"))
        ]
        if missing_prov or not art_list:
            self._emit(
                findings,
                "EVID-014",
                f"IPE provenance metadata missing on artifacts: {', '.join(missing_prov[:5]) or 'none'}.",
                file_path,
                "evidence.artifacts[*].provenance",
            )

        # EVID-015: IPE query parameter & date filter audit
        ipe = _as_dict(bundle.get("ipe_controls"))
        params_logged = ipe.get("query_parameters_logged") is True
        date_matches = ipe.get("date_filter_matches_window") is True
        if not (params_logged and date_matches):
            self._emit(
                findings,
                "EVID-015",
                (
                    f"IPE extraction query verification gap: query_parameters_logged={params_logged}, "
                    f"date_filter_matches_window={date_matches}."
                ),
                file_path,
                "evidence.ipe_controls",
            )

        # EVID-016: Cross-system NTP/chrony UTC clock sync <= 1000 ms
        ntp_ok = ts_cfg.get("ntp_sync_verified") is True
        drift_ms = _as_float(ts_cfg.get("max_clock_drift_ms"), 99999.0)
        if not ntp_ok or drift_ms > 1000.0:
            self._emit(
                findings,
                "EVID-016",
                f"Clock sync drift violation: ntp_sync_verified={ntp_ok}, max_clock_drift_ms={drift_ms:.1f}.",
                file_path,
                "evidence.timestamping.ntp",
            )

        # EVID-017: Unique artifact IDs & deterministic sorting
        art_ids = [str(a.get("artifact_id", "")) for a in art_list]
        unique_ok = bool(art_ids) and all(bool(i) for i in art_ids) and len(art_ids) == len(set(art_ids))
        sorted_ok = art_ids == sorted(art_ids)
        if not (unique_ok and sorted_ok):
            self._emit(
                findings,
                "EVID-017",
                f"Artifact ordering/uniqueness violation: unique_ok={unique_ok}, sorted_ok={sorted_ok}.",
                file_path,
                "evidence.artifacts[*].artifact_id",
            )

        # EVID-018: Every in-scope TSC criterion mapped to >= 1 artifact
        declared_scope = [str(c) for c in tsc_scope] if isinstance(tsc_scope, list) else []
        covered_criteria: set[str] = set()
        for a in art_list:
            crit = a.get("tsc_criteria")
            if isinstance(crit, list):
                covered_criteria.update(str(c) for c in crit)
            elif isinstance(crit, str) and crit:
                covered_criteria.add(crit)
        unmapped = sorted(set(declared_scope) - covered_criteria)
        if not declared_scope or unmapped:
            self._emit(
                findings,
                "EVID-018",
                f"Unmapped in-scope AICPA TSC criteria lacking evidence: {unmapped or ['empty_scope']}.",
                file_path,
                "evidence.manifest.tsc_scope",
            )

        # EVID-019: Subservice vendor bridge letter continuity (0-day gap)
        subsvc = _as_dict(bundle.get("subservice_continuity"))
        sub_gap = _as_int(subsvc.get("coverage_gap_days"), 1)
        if sub_gap > 0:
            self._emit(
                findings,
                "EVID-019",
                f"Subservice organization coverage gap detected: coverage_gap_days={sub_gap}.",
                file_path,
                "evidence.subservice_continuity",
            )

        # EVID-020: Workpaper metadata normalization
        missing_meta = [
            str(a.get("artifact_id", idx))
            for idx, a in enumerate(art_list)
            if not (a.get("control_id") and a.get("environment") and a.get("description"))
        ]
        if missing_meta or not art_list:
            self._emit(
                findings,
                "EVID-020",
                f"Incomplete workpaper metadata on artifacts: {', '.join(missing_meta[:5]) or 'none'}.",
                file_path,
                "evidence.artifacts[*].metadata",
            )

        return findings


def build_compliant_evidence_bundle() -> dict[str, Any]:
    """Return a clean, cryptographically sealed evidence bundle passing all 20 EVID rules."""
    raw_artifacts = [
        {
            "artifact_id": "EV-001-IAM-MFA",
            "control_id": "SOC2CC-001",
            "tsc_criteria": ["CC6.1", "CC6.2", "CC6.3"],
            "environment": "idp",
            "description": "Okta phishing-resistant WebAuthn MFA posture snapshot",
            "collected_at": "2026-01-15T00:00:00Z",
            "age_hours": 6.0,
            "ttl_hours": 168.0,
            "source_system": "okta-idp",
            "collector_query": "GET /api/v1/policies?type=MFA_ENROLL&window=2026-Q1",
            "collected_by": "soc2-collector-ro@laabe.internal",
            "payload": {"mfa_coverage_pct": 100.0, "webauthn_required": True, "active_users": 142},
        },
        {
            "artifact_id": "EV-002-GIT-PR-SOD",
            "control_id": "SOC2CC-005",
            "tsc_criteria": ["CC8.1", "PI1.1"],
            "environment": "ci",
            "description": "GitHub branch protection and PR peer-review ledger export",
            "collected_at": "2026-02-10T00:00:00Z",
            "age_hours": 12.0,
            "ttl_hours": 168.0,
            "source_system": "github-enterprise",
            "collector_query": "GET /orgs/acme/repos/core/branches/main/protection",
            "collected_by": "soc2-collector-ro@laabe.internal",
            "payload": {"required_approvals": 2, "self_approve_blocked": True, "prs_merged": 318},
        },
        {
            "artifact_id": "EV-003-SIEM-VULN",
            "control_id": "SOC2CC-008",
            "tsc_criteria": ["CC7.1", "CC7.2", "CC7.4"],
            "environment": "prod",
            "description": "SIEM/EDR fleet coverage and 14-day CVE SLA attestation",
            "collected_at": "2026-03-05T00:00:00Z",
            "age_hours": 4.0,
            "ttl_hours": 168.0,
            "source_system": "datadog-siem",
            "collector_query": "POST /api/v2/compliance/fleet_summary?window=2026-Q1",
            "collected_by": "soc2-collector-ro@laabe.internal",
            "payload": {"hosts_monitored": 84, "hosts_total": 84, "critical_cves_past_sla": 0},
        },
        {
            "artifact_id": "EV-004-DR-KMS-VENDOR",
            "control_id": "SOC2CC-011",
            "tsc_criteria": ["A1.2", "C1.1", "C1.2", "CC9.2", "P1.1"],
            "environment": "prod",
            "description": "Quarterly DR restore drill, KMS rotation, and vendor CUEC bundle",
            "collected_at": "2026-03-30T00:00:00Z",
            "age_hours": 8.0,
            "ttl_hours": 168.0,
            "source_system": "aws-backup-kms",
            "collector_query": "aws backup list-restore-jobs --by-status COMPLETED",
            "collected_by": "soc2-collector-ro@laabe.internal",
            "payload": {"dr_drill_passed": True, "rto_minutes": 18, "kms_rotation": True},
        },
    ]

    for art in raw_artifacts:
        art["sha256"] = compute_artifact_digest(art["payload"])

    merkle_root = compute_merkle_root([a["sha256"] for a in raw_artifacts])

    return {
        "manifest": {
            "schema_version": "soc2-cpa-bundle/2.0",
            "entity_id": "acme-cloud-inc",
            "period_start": "2025-04-01T00:00:00Z",
            "period_end": "2026-03-31T23:59:59Z",
            "artifact_count": len(raw_artifacts),
            "tsc_scope": [
                "CC6.1",
                "CC6.2",
                "CC6.3",
                "CC7.1",
                "CC7.2",
                "CC7.4",
                "CC8.1",
                "CC9.2",
                "A1.2",
                "C1.1",
                "C1.2",
                "PI1.1",
                "P1.1",
            ],
        },
        "merkle_root": merkle_root,
        "timestamping": {
            "rfc3161_timestamp_verified": True,
            "tsa_authority": "DigiCert-RFC3161-TSA",
            "ntp_sync_verified": True,
            "max_clock_drift_ms": 14.2,
        },
        "observation_window": {
            "required_window_days": 365,
            "window_coverage_days": 365,
            "max_gap_days": 26,
        },
        "populations": {
            "hr_terminations": {
                "system_of_record_count": 14,
                "exported_count": 14,
                "population_hash_verified": True,
            },
            "git_prs": {
                "system_of_record_count": 318,
                "exported_count": 318,
                "population_hash_verified": True,
            },
            "change_tickets": {
                "system_of_record_count": 318,
                "exported_count": 318,
                "population_hash_verified": True,
            },
        },
        "cpa_sampling": {
            "population_size": 318,
            "sample_size": 25,
            "quarters_covered": 4,
            "expected_quarters": 4,
            "stratified_seed_recorded": True,
        },
        "sanitization": {
            "secret_redaction_verified": True,
        },
        "storage": {
            "worm_object_lock_enabled": True,
            "object_lock_mode": "COMPLIANCE",
            "retention_days": 2555,
        },
        "collector": {
            "read_only_scoped": True,
            "write_scopes_detected": 0,
        },
        "exceptions": {
            "unlinked_exceptions": 0,
            "unsigned_compensating_controls": 0,
        },
        "auditor_delivery": {
            "auditor_portal_read_only": True,
            "bundle_signed": True,
            "time_limited_access": True,
        },
        "ipe_controls": {
            "query_parameters_logged": True,
            "date_filter_matches_window": True,
        },
        "subservice_continuity": {
            "coverage_gap_days": 0,
        },
        "artifacts": raw_artifacts,
    }
