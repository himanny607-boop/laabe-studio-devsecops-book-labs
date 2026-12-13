#!/usr/bin/env python3
"""
Book252 Module 3 — R2 SigV4 Presigned URL Engine, Edge Cache Policy & Cost Governor.
Zero-dependency Python 3.11+ library implementing:
  - AWS SigV4-compatible Cloudflare R2 Presigned URL signing & verification (PUT/GET)
  - Strict path-traversal, MIME, content-length, and TTL (<= 900s) enforcement
  - Edge Cache-Control + ETag + stale-while-revalidate header planner
  - 2027 Cloudflare Workers + D1 + R2 + Queues Unit Economics & Budget Circuit Breaker
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import hashlib
import hmac
import re
import urllib.parse
from typing import Any

SAFE_OBJECT_KEY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/\-]{0,511}$")
ALLOWED_UPLOAD_MIMES = frozenset({
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/webp",
    "application/json",
    "text/csv",
    "application/zip",
    "video/mp4",
})


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_access_key: str, date_stamp: str, region: str = "auto", service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def validate_object_key(object_key: str, *, tenant_prefix: str | None = None) -> str:
    """Reject path traversal, null bytes, leading slashes, and cross-tenant escapes."""
    if not isinstance(object_key, str) or not object_key:
        raise ValueError("object_key must be a non-empty string")
    if "\x00" in object_key or "\\" in object_key or ".." in object_key.split("/"):
        raise ValueError("Path traversal or illegal characters in object_key")
    if object_key.startswith("/") or "//" in object_key:
        raise ValueError("object_key must not start with '/' or contain '//'")
    if not SAFE_OBJECT_KEY_RE.fullmatch(object_key):
        raise ValueError("object_key contains disallowed characters or exceeds 512 chars")
    if tenant_prefix is not None:
        norm_prefix = tenant_prefix.strip("/") + "/"
        if not object_key.startswith(norm_prefix):
            raise PermissionError(f"object_key '{object_key}' escapes tenant prefix '{norm_prefix}'")
    return object_key


def generate_r2_presigned_url(
    *,
    account_id: str,
    bucket: str,
    object_key: str,
    access_key_id: str,
    secret_access_key: str,
    method: str = "GET",
    expires_seconds: int = 300,
    max_ttl_seconds: int = 900,
    tenant_prefix: str | None = None,
    content_type: str | None = None,
    now_utc: _dt.datetime | None = None,
) -> dict[str, Any]:
    """Generate a deterministic SigV4 presigned URL for Cloudflare R2."""
    method_u = method.upper()
    if method_u not in ("GET", "PUT", "HEAD"):
        raise ValueError(f"Unsupported HTTP method for R2 presigned URL: {method}")
    if not account_id or not bucket or not access_key_id or not secret_access_key:
        raise ValueError("account_id, bucket, access_key_id, and secret_access_key are required")
    if not (1 <= expires_seconds <= max_ttl_seconds):
        raise ValueError(f"expires_seconds must be within 1..{max_ttl_seconds}")
    validate_object_key(object_key, tenant_prefix=tenant_prefix)
    if method_u == "PUT" and content_type is not None and content_type not in ALLOWED_UPLOAD_MIMES:
        raise ValueError(f"Disallowed upload MIME type: {content_type}")

    now = now_utc or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=_dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    region = "auto"
    service = "s3"
    host = f"{account_id}.r2.cloudflarestorage.com"
    canonical_uri = "/" + urllib.parse.quote(f"{bucket}/{object_key}", safe="/-_.~")
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"

    signed_headers_map = {"host": host}
    if method_u == "PUT" and content_type:
        signed_headers_map["content-type"] = content_type
    signed_header_names = ";".join(sorted(signed_headers_map.keys()))
    canonical_headers = "".join(f"{k}:{signed_headers_map[k]}\n" for k in sorted(signed_headers_map.keys()))

    query_params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{access_key_id}/{credential_scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires_seconds),
        "X-Amz-SignedHeaders": signed_header_names,
    }
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(query_params.items())
    )
    canonical_request = "\n".join([
        method_u,
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_header_names,
        "UNSIGNED-PAYLOAD",
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sigv4_signing_key(secret_access_key, date_stamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    url = f"https://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    return {
        "url": url,
        "method": method_u,
        "expires_at_utc": (now + _dt.timedelta(seconds=expires_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signed_headers": signed_header_names,
        "signature": signature,
    }


def verify_r2_presigned_url(
    *,
    url: str,
    method: str,
    secret_access_key: str,
    content_type: str | None = None,
    now_utc: _dt.datetime | None = None,
) -> tuple[bool, str]:
    """Verify SigV4 signature and expiration window in constant time."""
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    required = ("X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature")
    for k in required:
        if k not in qs or not qs[k][0]:
            return False, f"missing_param:{k}"
    if qs["X-Amz-Algorithm"][0] != "AWS4-HMAC-SHA256":
        return False, "invalid_algorithm"

    amz_date = qs["X-Amz-Date"][0]
    try:
        issued = _dt.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=_dt.timezone.utc)
        expires = int(qs["X-Amz-Expires"][0])
    except ValueError:
        return False, "invalid_timestamp_or_ttl"

    now = now_utc or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=_dt.timezone.utc)
    if now > issued + _dt.timedelta(seconds=expires):
        return False, "expired"
    if now < issued - _dt.timedelta(seconds=60):
        return False, "not_yet_valid"

    cred_parts = qs["X-Amz-Credential"][0].split("/")
    if len(cred_parts) != 5:
        return False, "malformed_credential"
    _, date_stamp, region, service, term = cred_parts
    if term != "aws4_request":
        return False, "invalid_credential_terminator"

    signed_headers_str = qs["X-Amz-SignedHeaders"][0]
    signed_headers = signed_headers_str.split(";")
    hdr_values: dict[str, str] = {"host": parsed.netloc}
    if content_type:
        hdr_values["content-type"] = content_type
    canonical_headers_lines = []
    for h in signed_headers:
        if h not in hdr_values:
            return False, f"missing_signed_header:{h}"
        canonical_headers_lines.append(f"{h}:{hdr_values[h]}\n")
    canonical_headers = "".join(canonical_headers_lines)

    unsigned_params = {k: qs[k][0] for k in qs if k != "X-Amz-Signature"}
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(unsigned_params.items())
    )
    canonical_request = "\n".join([
        method.upper(),
        parsed.path,
        canonical_query,
        canonical_headers,
        signed_headers_str,
        "UNSIGNED-PAYLOAD",
    ])
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sigv4_signing_key(secret_access_key, date_stamp, region, service)
    expected_sig = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, qs["X-Amz-Signature"][0]):
        return False, "signature_mismatch"
    return True, "ok"


# --- Edge Cache-Control & ETag Planner ---

def build_edge_cache_headers(
    *,
    visibility: str,
    max_age_sec: int,
    s_maxage_sec: int | None = None,
    swr_sec: int = 0,
    immutable: bool = False,
    payload_bytes: bytes | None = None,
) -> dict[str, str]:
    """Build deterministic RFC 9111 Cache-Control, ETag, and Vary headers for Workers + R2."""
    if visibility not in ("public", "private", "no-store"):
        raise ValueError("visibility must be 'public', 'private', or 'no-store'")
    if max_age_sec < 0 or swr_sec < 0:
        raise ValueError("max_age_sec and swr_sec must be >= 0")

    if visibility == "no-store":
        headers = {"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"}
    else:
        parts = [visibility, f"max-age={max_age_sec}"]
        if visibility == "public" and s_maxage_sec is not None:
            parts.append(f"s-maxage={s_maxage_sec}")
        if swr_sec > 0:
            parts.append(f"stale-while-revalidate={swr_sec}")
        if immutable:
            parts.append("immutable")
        headers = {"Cache-Control": ", ".join(parts)}
    headers["Vary"] = "Accept-Encoding" if visibility == "public" else "Authorization, Cookie, Accept-Encoding"
    if payload_bytes is not None:
        headers["ETag"] = f'"{hashlib.sha256(payload_bytes).hexdigest()[:24]}"'
    return headers


# --- 2027 Edge SaaS Cost Estimator & Budget Circuit Breaker ---

@dataclasses.dataclass(frozen=True)
class EdgeUsageMetrics:
    worker_requests: int
    avg_cpu_ms: float
    d1_rows_read: int
    d1_rows_written: int
    d1_storage_gb: float
    r2_storage_gb: float
    r2_class_a_ops: int
    r2_class_b_ops: int
    r2_egress_gb: float
    queue_operations: int = 0


def estimate_cloudflare_monthly_cost(u: EdgeUsageMetrics, *, monthly_budget_usd: float = 100.0) -> dict[str, Any]:
    """
    Estimate 2027 Cloudflare Workers Paid + D1 + R2 + Queues monthly bill
    and compare against equivalent AWS S3 egress charges ($0.09/GB).
    """
    for f_name, val in dataclasses.asdict(u).items():
        if val < 0:
            raise ValueError(f"{f_name} must be >= 0")
    if monthly_budget_usd <= 0:
        raise ValueError("monthly_budget_usd must be > 0")

    base_plan = 5.00
    # Workers Paid: 10M req included, $0.30/M extra; 30M CPU-ms included, $0.02/M extra
    billable_req_m = max(0.0, (u.worker_requests - 10_000_000) / 1_000_000)
    workers_req_cost = billable_req_m * 0.30
    total_cpu_ms = u.worker_requests * u.avg_cpu_ms
    billable_cpu_m = max(0.0, (total_cpu_ms - 30_000_000) / 1_000_000)
    workers_cpu_cost = billable_cpu_m * 0.02

    # D1 Paid: 25B rows read ($0.001/M over), 50M rows written ($1.00/M over), 5GB included ($0.75/GB over)
    d1_read_cost = max(0.0, (u.d1_rows_read - 25_000_000_000) / 1_000_000) * 0.001
    d1_write_cost = max(0.0, (u.d1_rows_written - 50_000_000) / 1_000_000) * 1.00
    d1_storage_cost = max(0.0, u.d1_storage_gb - 5.0) * 0.75

    # R2: 10GB storage free ($0.015/GB), 1M Class A ($4.50/M), 10M Class B ($0.36/M), $0 Egress
    r2_storage_cost = max(0.0, u.r2_storage_gb - 10.0) * 0.015
    r2_class_a_cost = max(0.0, (u.r2_class_a_ops - 1_000_000) / 1_000_000) * 4.50
    r2_class_b_cost = max(0.0, (u.r2_class_b_ops - 10_000_000) / 1_000_000) * 0.36
    r2_egress_cost = 0.0
    aws_s3_egress_avoided = round(u.r2_egress_gb * 0.09, 2)

    # Queues: 1M ops included, $0.40/M extra
    queue_cost = max(0.0, (u.queue_operations - 1_000_000) / 1_000_000) * 0.40

    total = round(
        base_plan + workers_req_cost + workers_cpu_cost
        + d1_read_cost + d1_write_cost + d1_storage_cost
        + r2_storage_cost + r2_class_a_cost + r2_class_b_cost + queue_cost,
        4,
    )
    ratio = total / monthly_budget_usd
    if ratio >= 1.0:
        breaker_state = "CIRCUIT_OPEN"
    elif ratio >= 0.80:
        breaker_state = "THROTTLE"
    else:
        breaker_state = "NORMAL"

    return {
        "total_monthly_usd": round(total, 2),
        "budget_usd": monthly_budget_usd,
        "budget_utilization_pct": round(ratio * 100.0, 2),
        "circuit_breaker_state": breaker_state,
        "r2_egress_usd": r2_egress_cost,
        "aws_s3_egress_savings_usd": aws_s3_egress_avoided,
        "breakdown": {
            "base_plan": base_plan,
            "workers_requests": round(workers_req_cost, 4),
            "workers_cpu": round(workers_cpu_cost, 4),
            "d1_reads": round(d1_read_cost, 4),
            "d1_writes": round(d1_write_cost, 4),
            "d1_storage": round(d1_storage_cost, 4),
            "r2_storage": round(r2_storage_cost, 4),
            "r2_class_a": round(r2_class_a_cost, 4),
            "r2_class_b": round(r2_class_b_cost, 4),
            "queues": round(queue_cost, 4),
        },
    }
