"""Zero-dependency AWS CloudTrail normalizer and SHA-256 digest chain verifier.

Designed for Python 3.11+ using only the standard library. Companion module
for Book153 (CloudTrail SIEM & Detection-as-Code Engineering Playbook),
aligned with LS-79 and tool_149 pipelines.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Any, Iterable, Optional

AWS_SERVICE_DOMAIN_RE = re.compile(r"^[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$", re.IGNORECASE)


def parse_utc_timestamp(value: str) -> tuple[str, float]:
    """Parse an ISO-8601 timestamp string into canonical UTC ISO-8601 and epoch seconds."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    canonical = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return canonical, dt.timestamp()


def classify_source_ip(source_ip: str) -> str:
    """Classify a CloudTrail sourceIPAddress into private/loopback/public/aws_service/unknown."""
    if not source_ip or not isinstance(source_ip, str):
        return "unknown"
    candidate = source_ip.strip()
    if not candidate:
        return "unknown"
    lowered = candidate.lower()
    if lowered in {"aws internal", "hidden"} or AWS_SERVICE_DOMAIN_RE.match(lowered):
        return "aws_service"
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        if "amazonaws.com" in lowered or lowered.endswith(".aws"):
            return "aws_service"
        return "unknown"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_reserved:
        return "private"
    if ip_obj.is_global:
        return "public"
    return "unknown"


def fingerprint_user_agent(user_agent: str) -> str:
    """Fingerprint common automation, CLI, SDK, console, and assessment User-Agents."""
    if not user_agent or not isinstance(user_agent, str):
        return "unknown"
    ua = user_agent.strip().lower()
    if not ua:
        return "unknown"
    if "pacu" in ua:
        return "pacu"
    if "kali" in ua:
        return "kali"
    if "terraform" in ua or "opentofu" in ua:
        return "terraform"
    if "aws-cli" in ua or "awscli" in ua:
        return "aws-cli"
    if "boto3" in ua or "botocore" in ua:
        return "boto3"
    if (
        "console.amazonaws.com" in ua
        or "aws-internal/3" in ua
        or "signin.amazonaws.com" in ua
        or "mozilla/5.0" in ua
    ):
        return "console"
    if "aws-sdk" in ua:
        return "sdk"
    if AWS_SERVICE_DOMAIN_RE.match(ua) or "amazonaws.com" in ua:
        return "aws-service"
    return "unknown"


def _extract_principal_name(arn: str, fallback: str = "") -> str:
    if arn:
        if "/" in arn:
            return arn.rsplit("/", 1)[-1]
        if ":" in arn:
            return arn.rsplit(":", 1)[-1]
    return fallback or "unknown"


def classify_principal(user_identity: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize AWS CloudTrail userIdentity block into standard principal attributes."""
    ui = user_identity if isinstance(user_identity, dict) else {}
    raw_type = str(ui.get("type", "") or "").strip()
    arn = str(ui.get("arn", "") or "").strip()
    account_id = str(ui.get("accountId", "") or "").strip()
    access_key_id = str(ui.get("accessKeyId", "") or "").strip()
    invoked_by = str(ui.get("invokedBy", "") or "").strip()

    session_ctx = ui.get("sessionContext") if isinstance(ui.get("sessionContext"), dict) else {}
    attrs = session_ctx.get("attributes") if isinstance(session_ctx.get("attributes"), dict) else {}
    issuer = (
        session_ctx.get("sessionIssuer")
        if isinstance(session_ctx.get("sessionIssuer"), dict)
        else {}
    )

    mfa_raw = attrs.get("mfaAuthenticated")
    mfa_authenticated: Optional[bool]
    if isinstance(mfa_raw, bool):
        mfa_authenticated = mfa_raw
    elif isinstance(mfa_raw, str):
        low = mfa_raw.strip().lower()
        if low == "true":
            mfa_authenticated = True
        elif low == "false":
            mfa_authenticated = False
        else:
            mfa_authenticated = None
    else:
        mfa_authenticated = None

    session_issuer_arn = str(issuer.get("arn", "") or "").strip()
    session_issuer_type = str(issuer.get("type", "") or "").strip()
    if not account_id and issuer.get("accountId"):
        account_id = str(issuer.get("accountId", "")).strip()

    if raw_type == "Root" or ":root" in arn:
        principal_type = "Root"
        principal_name = "root"
    elif raw_type == "IAMUser":
        principal_type = "IAMUser"
        principal_name = str(ui.get("userName", "") or "") or _extract_principal_name(arn)
    elif raw_type == "AssumedRole":
        principal_type = "AssumedRole"
        principal_name = _extract_principal_name(arn, str(issuer.get("userName", "") or ""))
    elif raw_type == "AWSService" or (not raw_type and invoked_by):
        principal_type = "AWSService"
        principal_name = invoked_by or _extract_principal_name(arn, "aws-service")
    elif raw_type in {"FederatedUser", "WebIdentityUser", "SAMLUser", "IdentityCenterUser"}:
        principal_type = "FederatedUser"
        principal_name = str(ui.get("userName", "") or "") or _extract_principal_name(
            arn, str(ui.get("principalId", "") or "")
        )
    elif raw_type == "AWSAccount":
        principal_type = "AssumedRole" if ":assumed-role/" in arn else "FederatedUser"
        principal_name = _extract_principal_name(arn, str(ui.get("principalId", "") or ""))
    else:
        principal_type = "Unknown"
        principal_name = _extract_principal_name(arn, str(ui.get("principalId", "") or ""))

    return {
        "principal_type": principal_type,
        "principal_arn": arn or (f"service:{invoked_by}" if invoked_by else ""),
        "principal_name": principal_name,
        "principal_account_id": account_id,
        "session_issuer_arn": session_issuer_arn,
        "session_issuer_type": session_issuer_type,
        "mfa_authenticated": mfa_authenticated,
        "access_key_id": access_key_id,
    }


@dataclass(slots=True)
class NormalizedEvent:
    """Canonical CloudTrail event representation for downstream detection and forensics."""

    event_id: str
    event_time: str
    event_timestamp: float
    event_source: str
    event_name: str
    aws_region: str
    recipient_account_id: str
    principal_account_id: str
    principal_type: str
    principal_arn: str
    principal_name: str
    session_issuer_arn: str
    session_issuer_type: str
    mfa_authenticated: Optional[bool]
    source_ip: str
    source_ip_class: str
    user_agent: str
    user_agent_tool: str
    error_code: str = ""
    error_message: str = ""
    read_only: Optional[bool] = None
    event_type: str = "AwsApiCall"
    access_key_id: str = ""
    request_parameters: dict[str, Any] = field(default_factory=dict)
    response_elements: dict[str, Any] = field(default_factory=dict)
    additional_event_data: dict[str, Any] = field(default_factory=dict)
    resources: list[dict[str, Any]] = field(default_factory=list)
    raw_event: dict[str, Any] = field(default_factory=dict)
    source_file: str = ""

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        """Serialize normalized event to a plain dictionary."""
        data = asdict(self)
        if not include_raw:
            data.pop("raw_event", None)
        return data


def normalize_record(record: dict[str, Any], source_file: str = "") -> NormalizedEvent:
    """Transform a raw AWS CloudTrail record dict into a NormalizedEvent."""
    if not isinstance(record, dict):
        raise ValueError("CloudTrail record must be a JSON object")

    event_time_raw = str(record.get("eventTime", "") or "").strip()
    if event_time_raw:
        event_time, event_ts = parse_utc_timestamp(event_time_raw)
    else:
        event_time, event_ts = "1970-01-01T00:00:00Z", 0.0

    principal = classify_principal(record.get("userIdentity"))
    source_ip = str(record.get("sourceIPAddress", "") or "").strip()
    user_agent = str(record.get("userAgent", "") or "").strip()
    recipient_account = str(
        record.get("recipientAccountId") or principal["principal_account_id"] or ""
    ).strip()

    additional = (
        record.get("additionalEventData")
        if isinstance(record.get("additionalEventData"), dict)
        else {}
    )
    mfa_auth = principal["mfa_authenticated"]
    if mfa_auth is None and "MFAUsed" in additional:
        mfa_used_val = str(additional.get("MFAUsed", "")).strip().lower()
        if mfa_used_val in {"yes", "true"}:
            mfa_auth = True
        elif mfa_used_val in {"no", "false"}:
            mfa_auth = False

    req_params = (
        record.get("requestParameters")
        if isinstance(record.get("requestParameters"), dict)
        else {}
    )
    resp_elems = (
        record.get("responseElements")
        if isinstance(record.get("responseElements"), dict)
        else {}
    )
    resources = record.get("resources") if isinstance(record.get("resources"), list) else []

    read_only_raw = record.get("readOnly")
    read_only = read_only_raw if isinstance(read_only_raw, bool) else None

    event_id = str(record.get("eventID", "") or "").strip()
    if not event_id:
        digest_seed = f"{event_time}|{record.get('eventSource','')}|{record.get('eventName','')}|{source_ip}"
        event_id = hashlib.sha256(digest_seed.encode("utf-8")).hexdigest()[:16]

    return NormalizedEvent(
        event_id=event_id,
        event_time=event_time,
        event_timestamp=event_ts,
        event_source=str(record.get("eventSource", "") or "").strip(),
        event_name=str(record.get("eventName", "") or "").strip(),
        aws_region=str(record.get("awsRegion", "") or "us-east-1").strip(),
        recipient_account_id=recipient_account,
        principal_account_id=principal["principal_account_id"] or recipient_account,
        principal_type=principal["principal_type"],
        principal_arn=principal["principal_arn"],
        principal_name=principal["principal_name"],
        session_issuer_arn=principal["session_issuer_arn"],
        session_issuer_type=principal["session_issuer_type"],
        mfa_authenticated=mfa_auth,
        source_ip=source_ip,
        source_ip_class=classify_source_ip(source_ip),
        user_agent=user_agent,
        user_agent_tool=fingerprint_user_agent(user_agent),
        error_code=str(record.get("errorCode", "") or "").strip(),
        error_message=str(record.get("errorMessage", "") or "").strip(),
        read_only=read_only,
        event_type=str(record.get("eventType", "") or "AwsApiCall").strip(),
        access_key_id=principal["access_key_id"],
        request_parameters=req_params,
        response_elements=resp_elems,
        additional_event_data=additional,
        resources=resources,
        raw_event=record,
        source_file=source_file,
    )


def _read_text_auto_gz(path: Path) -> str:
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return fh.read()
    return path.read_text(encoding="utf-8")


def _extract_records_from_payload(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        if isinstance(payload.get("Records"), list):
            return [r for r in payload["Records"] if isinstance(r, dict)]
        if "eventName" in payload or "eventSource" in payload:
            return [payload]
        return []
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    return []


def load_cloudtrail_records_with_source(path: str | Path) -> list[tuple[dict[str, Any], str]]:
    """Load raw CloudTrail records from a JSON, JSONL, GZ file, or directory."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"CloudTrail input path does not exist: {target}")

    files: list[Path]
    if target.is_dir():
        files = sorted(
            p
            for p in target.rglob("*")
            if p.is_file()
            and (
                p.name.endswith(".json")
                or p.name.endswith(".jsonl")
                or p.name.endswith(".ndjson")
                or p.name.endswith(".json.gz")
                or p.name.endswith(".jsonl.gz")
            )
        )
    else:
        files = [target]

    results: list[tuple[dict[str, Any], str]] = []
    for file_path in files:
        content = _read_text_auto_gz(file_path).strip()
        if not content:
            continue
        is_jsonl = file_path.name.endswith((".jsonl", ".ndjson", ".jsonl.gz"))
        if not is_jsonl:
            try:
                parsed = json.loads(content)
                for rec in _extract_records_from_payload(parsed):
                    results.append((rec, str(file_path)))
                continue
            except json.JSONDecodeError:
                # Fallback to line-delimited JSON parsing
                pass
        for line_no, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed_line = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Malformed JSON in {file_path} at line {line_no}: {exc}"
                ) from exc
            for rec in _extract_records_from_payload(parsed_line):
                results.append((rec, str(file_path)))
    return results


def load_cloudtrail_records(path: str | Path) -> list[dict[str, Any]]:
    """Load raw CloudTrail records from a single file or directory."""
    return [rec for rec, _ in load_cloudtrail_records_with_source(path)]


def load_and_normalize(path: str | Path) -> list[NormalizedEvent]:
    """Load and normalize CloudTrail events, sorted chronologically by UTC timestamp."""
    pairs = load_cloudtrail_records_with_source(path)
    events = [normalize_record(rec, source_file=src) for rec, src in pairs]
    events.sort(key=lambda ev: (ev.event_timestamp, ev.event_id))
    return events


def sha256_file(path: str | Path) -> str:
    """Compute hex SHA-256 hash of a file on disk."""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_canonical_json(data: dict[str, Any]) -> str:
    """Compute SHA-256 over canonicalized JSON bytes for digest chaining."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(slots=True)
class DigestVerificationIssue:
    """Represents a single integrity violation detected in a CloudTrail digest chain."""

    severity: str
    code: str
    digest_file: str
    target_file: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DigestVerificationResult:
    """Summary of an AWS CloudTrail SHA-256 digest chain verification pass."""

    valid: bool
    digests_checked: int
    log_files_checked: int
    chain_start_time: str
    chain_end_time: str
    issues: list[DigestVerificationIssue] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "digests_checked": self.digests_checked,
            "log_files_checked": self.log_files_checked,
            "chain_start_time": self.chain_start_time,
            "chain_end_time": self.chain_end_time,
            "issue_count": len(self.issues),
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _resolve_log_path(entry: dict[str, Any], log_base_dir: Optional[Path], digest_path: Path) -> Path:
    s3_obj = str(entry.get("s3Object", "") or "").strip()
    if not s3_obj:
        return Path("")
    candidate = Path(s3_obj)
    if candidate.is_absolute() and candidate.exists():
        return candidate
    if log_base_dir is not None:
        direct = log_base_dir / s3_obj
        if direct.exists():
            return direct
        by_name = log_base_dir / candidate.name
        if by_name.exists():
            return by_name
        return direct
    sibling = digest_path.parent / candidate.name
    if sibling.exists():
        return sibling
    return digest_path.parent / s3_obj


def verify_digest_chain(
    digest_paths: Iterable[str | Path],
    log_base_dir: str | Path | None = None,
    verify_log_hashes: bool = True,
    preserve_order: bool = False,
) -> DigestVerificationResult:
    """Verify SHA-256 integrity across a chain of AWS CloudTrail digest files and logs.

    Checks performed:
    1. Digest JSON well-formedness and required timestamp/hash fields.
    2. Chronological monotonicity (detects timestamp rollback or invalid time windows).
    3. Cryptographic linkage: previousDigestHashValue matches the preceding digest's
       raw file SHA-256 (or canonical JSON SHA-256) and previousDigestS3Object matches.
    4. Referenced CloudTrail log files exist and match their recorded SHA-256 hashValue.
    """
    paths = [Path(p) for p in digest_paths]
    if not paths:
        return DigestVerificationResult(
            valid=False,
            digests_checked=0,
            log_files_checked=0,
            chain_start_time="",
            chain_end_time="",
            issues=[
                DigestVerificationIssue(
                    severity="high",
                    code="EMPTY_DIGEST_CHAIN",
                    digest_file="",
                    detail="No digest files supplied for verification.",
                )
            ],
        )

    base_dir = Path(log_base_dir) if log_base_dir is not None else None
    loaded: list[dict[str, Any]] = []
    issues: list[DigestVerificationIssue] = []

    for idx, dpath in enumerate(paths):
        if not dpath.exists():
            issues.append(
                DigestVerificationIssue(
                    severity="critical",
                    code="MISSING_DIGEST_FILE",
                    digest_file=str(dpath),
                    detail="Digest file not found on disk.",
                )
            )
            continue
        try:
            raw_text = _read_text_auto_gz(dpath)
            payload = json.loads(raw_text)
        except Exception as exc:
            issues.append(
                DigestVerificationIssue(
                    severity="critical",
                    code="INVALID_DIGEST_JSON",
                    digest_file=str(dpath),
                    detail=f"Unable to parse digest file: {exc}",
                )
            )
            continue

        start_str = str(payload.get("digestStartTime", "") or "")
        end_str = str(payload.get("digestEndTime", "") or "")
        try:
            canon_start, start_ts = parse_utc_timestamp(start_str)
            canon_end, end_ts = parse_utc_timestamp(end_str)
        except ValueError as exc:
            issues.append(
                DigestVerificationIssue(
                    severity="high",
                    code="INVALID_DIGEST_TIMESTAMP",
                    digest_file=str(dpath),
                    detail=str(exc),
                )
            )
            continue

        if end_ts < start_ts:
            issues.append(
                DigestVerificationIssue(
                    severity="critical",
                    code="TIMESTAMP_ROLLBACK",
                    digest_file=str(dpath),
                    detail=f"digestEndTime ({canon_end}) precedes digestStartTime ({canon_start}).",
                )
            )

        file_hash = sha256_file(dpath)
        canon_hash = sha256_canonical_json(payload)
        loaded.append(
            {
                "index": idx,
                "path": dpath,
                "payload": payload,
                "start_str": canon_start,
                "end_str": canon_end,
                "start_ts": start_ts,
                "end_ts": end_ts,
                "file_hash": file_hash,
                "canon_hash": canon_hash,
            }
        )

    if not loaded:
        return DigestVerificationResult(
            valid=False,
            digests_checked=0,
            log_files_checked=0,
            chain_start_time="",
            chain_end_time="",
            issues=issues,
        )

    ordered = loaded if preserve_order else sorted(loaded, key=lambda item: (item["end_ts"], item["index"]))
    log_files_checked = 0
    seen_digests_by_name: dict[str, dict[str, Any]] = {}

    for pos, item in enumerate(ordered):
        dpath: Path = item["path"]
        payload: dict[str, Any] = item["payload"]
        seen_digests_by_name[dpath.name] = item

        if pos > 0:
            prev = ordered[pos - 1]
            # Check timestamp regression across consecutive digests
            if item["end_ts"] < prev["end_ts"] or item["start_ts"] < prev["start_ts"]:
                issues.append(
                    DigestVerificationIssue(
                        severity="critical",
                        code="TIMESTAMP_ROLLBACK",
                        digest_file=str(dpath),
                        target_file=str(prev["path"]),
                        detail=(
                            f"Digest window {item['start_str']}..{item['end_str']} "
                            f"regresses behind previous digest {prev['start_str']}..{prev['end_str']}."
                        ),
                    )
                )

            expected_prev_hash = str(payload.get("previousDigestHashValue", "") or "").strip().lower()
            expected_prev_obj = str(payload.get("previousDigestS3Object", "") or "").strip()

            if not expected_prev_hash:
                issues.append(
                    DigestVerificationIssue(
                        severity="critical",
                        code="BROKEN_DIGEST_LINK",
                        digest_file=str(dpath),
                        target_file=str(prev["path"]),
                        detail="Missing previousDigestHashValue in chained digest.",
                    )
                )
            elif expected_prev_hash not in {prev["file_hash"], prev["canon_hash"]}:
                issues.append(
                    DigestVerificationIssue(
                        severity="critical",
                        code="DIGEST_HASH_MISMATCH",
                        digest_file=str(dpath),
                        target_file=str(prev["path"]),
                        detail=(
                            f"previousDigestHashValue mismatch: expected {expected_prev_hash}, "
                            f"previous digest actual SHA-256 is {prev['file_hash']}."
                        ),
                    )
                )

            if expected_prev_obj:
                prev_name = Path(expected_prev_obj).name
                if prev_name != prev["path"].name and str(prev["path"]) != expected_prev_obj:
                    issues.append(
                        DigestVerificationIssue(
                            severity="high",
                            code="BROKEN_DIGEST_LINK",
                            digest_file=str(dpath),
                            target_file=expected_prev_obj,
                            detail=(
                                f"previousDigestS3Object ({expected_prev_obj}) does not match "
                                f"preceding digest ({prev['path'].name})."
                            ),
                        )
                    )

        # Verify each referenced CloudTrail log file
        log_entries = payload.get("logFiles")
        if isinstance(log_entries, list):
            for entry in log_entries:
                if not isinstance(entry, dict):
                    continue
                log_files_checked += 1
                expected_hash = str(entry.get("hashValue", "") or "").strip().lower()
                resolved_log = _resolve_log_path(entry, base_dir, dpath)
                if not str(resolved_log) or not resolved_log.exists():
                    issues.append(
                        DigestVerificationIssue(
                            severity="critical",
                            code="MISSING_LOG_FILE",
                            digest_file=str(dpath),
                            target_file=str(entry.get("s3Object", "")),
                            detail="Referenced CloudTrail log file is missing (possible deletion).",
                        )
                    )
                    continue
                if verify_log_hashes:
                    if not expected_hash:
                        issues.append(
                            DigestVerificationIssue(
                                severity="high",
                                code="MISSING_LOG_HASH",
                                digest_file=str(dpath),
                                target_file=str(resolved_log),
                                detail="Digest entry omits required SHA-256 hashValue.",
                            )
                        )
                    else:
                        actual_hash = sha256_file(resolved_log)
                        if actual_hash != expected_hash:
                            issues.append(
                                DigestVerificationIssue(
                                    severity="critical",
                                    code="LOG_HASH_MISMATCH",
                                    digest_file=str(dpath),
                                    target_file=str(resolved_log),
                                    detail=(
                                        f"Log file SHA-256 tampering detected: digest recorded "
                                        f"{expected_hash}, disk file hashes to {actual_hash}."
                                    ),
                                )
                            )

    return DigestVerificationResult(
        valid=len(issues) == 0,
        digests_checked=len(loaded),
        log_files_checked=log_files_checked,
        chain_start_time=ordered[0]["start_str"],
        chain_end_time=ordered[-1]["end_str"],
        issues=issues,
    )
