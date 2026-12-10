"""Zero-Dependency Webhook HMAC-SHA256 Verification, Anti-Replay & Idempotent DLQ Engine.

Production-grade Python 3.11+ standard-library implementation combining:
- Canonical HMAC-SHA256 signing and zero-downtime signing_salt rotation
- Constant-time digest comparison via hmac.compare_digest
- Timestamp drift checks and SQLite WAL atomic nonce anti-replay ledger
- Idempotent event finite state machine with payload mismatch detection
- Exponential backoff with deterministic jitter, poison-pill DLQ, and safe replay
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import hashlib
import hmac
import json
import sqlite3
import time
from typing import Any, Callable, Mapping, Sequence

from sqlite_vault_core import run_write_transaction


class WebhookError(Exception):
    """Base exception for webhook verification and storage errors."""


class PayloadMismatchError(WebhookError):
    """Raised when an existing event_id is re-submitted with a different payload hash."""


class InvalidStateTransitionError(WebhookError):
    """Raised on illegal event finite state machine transitions."""


class PermanentWebhookError(WebhookError):
    """Handlers raise this to route poison-pill events directly to DEAD_LETTER."""


class WebhookStatus(StrEnum):
    RECEIVED = "RECEIVED"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    DEAD_LETTER = "DEAD_LETTER"


class PipelineAction(StrEnum):
    PROCESSED = "PROCESSED"
    DUPLICATE_SKIPPED = "DUPLICATE_SKIPPED"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    DEAD_LETTERED = "DEAD_LETTERED"
    REJECTED_SIGNATURE = "REJECTED_SIGNATURE"
    REJECTED_TIMESTAMP = "REJECTED_TIMESTAMP"
    REJECTED_REPLAY = "REJECTED_REPLAY"
    REJECTED_PAYLOAD_MISMATCH = "REJECTED_PAYLOAD_MISMATCH"


@dataclass(frozen=True, slots=True)
class SignatureVerificationResult:
    valid: bool
    matched_salt_index: int | None
    reason: str


@dataclass(frozen=True, slots=True)
class TimestampCheckResult:
    valid: bool
    skew_seconds: float
    reason: str


@dataclass(frozen=True, slots=True)
class ReplayCheckResult:
    accepted: bool
    reason: str
    nonce: str
    expires_at: int | None = None


@dataclass(frozen=True, slots=True)
class WebhookEventRecord:
    event_id: str
    event_type: str
    payload_sha256: str
    payload_body: str
    status: WebhookStatus
    attempt_count: int
    max_attempts: int
    next_retry_at: float | None
    last_error: str | None
    dlq_reason: str | None
    created_at: float
    updated_at: float
    completed_at: float | None


@dataclass(frozen=True, slots=True)
class DeliveryAttemptRecord:
    attempt_id: int
    event_id: str
    attempt_number: int
    started_at: float
    finished_at: float
    duration_ms: float
    outcome: str
    error_message: str | None


@dataclass(frozen=True, slots=True)
class IngestResult:
    event_id: str
    is_duplicate: bool
    status: WebhookStatus
    payload_sha256: str


@dataclass(frozen=True, slots=True)
class PipelineOutcome:
    action: PipelineAction
    event_id: str
    status: WebhookStatus | None
    detail: str
    attempt_count: int = 0


def canonicalize_payload(payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Convert raw bytes, text, or JSON mapping into deterministic UTF-8 bytes."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    if isinstance(payload, Mapping):
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    raise TypeError(f"Unsupported payload type: {type(payload).__name__}")


def payload_digest_sha256(canonical_payload: bytes) -> str:
    return hashlib.sha256(canonical_payload).hexdigest()


def deterministic_jitter(base_delay_s: float, attempt_number: int, event_id: str) -> float:
    """Compute bounded [0, 0.25 * base_delay_s] deterministic jitter per event/attempt."""
    material = f"{event_id}:{attempt_number}".encode("utf-8")
    digest = hashlib.sha256(material).digest()
    fraction = int.from_bytes(digest[:4], "big") / 0xFFFFFFFF
    return base_delay_s * 0.25 * fraction


class WebhookSignatureEngine:
    """HMAC-SHA256 webhook signer/verifier supporting multi-salt rotation.

    Signature format: ``v1=<64-hex-chars>`` over the canonical string:
    ``f"{timestamp}.{nonce}.{canonical_payload}"``
    """

    def __init__(
        self,
        active_salts: Sequence[str],
        *,
        version_prefix: str = "v1",
    ) -> None:
        cleaned = tuple(s for s in active_salts if s)
        if not cleaned:
            raise ValueError("active_salts must contain at least one non-empty signing_salt")
        if not version_prefix or "=" in version_prefix or "," in version_prefix:
            raise ValueError(f"Invalid version_prefix: {version_prefix!r}")
        self._active_salts: tuple[str, ...] = cleaned
        self._version_prefix = version_prefix

    @property
    def primary_salt(self) -> str:
        return self._active_salts[0]

    @property
    def active_salt_count(self) -> int:
        return len(self._active_salts)

    @staticmethod
    def build_signing_input(
        timestamp: int,
        nonce: str,
        canonical_payload: bytes,
    ) -> bytes:
        header_prefix = f"{int(timestamp)}.{nonce}.".encode("utf-8")
        return header_prefix + canonical_payload

    def _compute_digest(self, hmac_seed: str, signing_input: bytes) -> str:
        mac = hmac.new(hmac_seed.encode("utf-8"), signing_input, hashlib.sha256)
        return mac.hexdigest()

    def sign(
        self,
        timestamp: int,
        nonce: str,
        payload: bytes | str | Mapping[str, Any],
        *,
        channel_salt: str | None = None,
    ) -> str:
        """Sign a payload with the primary signing_salt (or an explicit channel_salt)."""
        if not nonce or "." in nonce:
            raise ValueError("nonce must be non-empty and must not contain '.'")
        canonical = canonicalize_payload(payload)
        signing_input = self.build_signing_input(timestamp, nonce, canonical)
        chosen_salt = self.primary_salt if channel_salt is None else channel_salt
        digest_hex = self._compute_digest(chosen_salt, signing_input)
        return f"{self._version_prefix}={digest_hex}"

    def parse_signatures(self, signature_header: str) -> tuple[str, ...]:
        """Extract hex signatures matching ``version_prefix`` from a header."""
        candidates: list[str] = []
        prefix = f"{self._version_prefix}="
        for raw_part in signature_header.split(","):
            part = raw_part.strip()
            if not part.startswith(prefix):
                continue
            hex_val = part[len(prefix) :].strip()
            if len(hex_val) == 64:
                candidates.append(hex_val)
        return tuple(candidates)

    def verify(
        self,
        signature_header: str,
        timestamp: int,
        nonce: str,
        payload: bytes | str | Mapping[str, Any],
    ) -> SignatureVerificationResult:
        """Verify header against all active signing_salts in constant time."""
        if not signature_header:
            return SignatureVerificationResult(False, None, "MISSING_SIGNATURE_HEADER")
        if not nonce or "." in nonce:
            return SignatureVerificationResult(False, None, "INVALID_NONCE_FORMAT")

        candidates = self.parse_signatures(signature_header)
        if not candidates:
            return SignatureVerificationResult(False, None, "MALFORMED_SIGNATURE_HEADER")

        canonical = canonicalize_payload(payload)
        signing_input = self.build_signing_input(timestamp, nonce, canonical)

        matched_index: int | None = None
        for idx, verifier_seed in enumerate(self._active_salts):
            expected = self._compute_digest(verifier_seed, signing_input)
            for candidate in candidates:
                is_equal = hmac.compare_digest(expected, candidate)
                if is_equal and matched_index is None:
                    matched_index = idx

        if matched_index is not None:
            return SignatureVerificationResult(True, matched_index, "OK")
        return SignatureVerificationResult(False, None, "SIGNATURE_MISMATCH")


class ReplayGuard:
    """Timestamp drift validator + SQLite WAL persistent nonce anti-replay ledger."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS webhook_nonces (
        nonce TEXT PRIMARY KEY,
        seen_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_webhook_nonces_expires
        ON webhook_nonces(expires_at, nonce);
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        max_past_skew_s: int = 300,
        max_future_skew_s: int = 30,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if max_past_skew_s <= 0:
            raise ValueError("max_past_skew_s must be positive")
        if max_future_skew_s < 0:
            raise ValueError("max_future_skew_s must be non-negative")
        self._conn = conn
        self._max_past_skew_s = max_past_skew_s
        self._max_future_skew_s = max_future_skew_s
        self._clock = clock
        self.init_schema()

    def init_schema(self) -> None:
        def _apply(c: sqlite3.Connection) -> None:
            for stmt in self.SCHEMA_SQL.strip().split(";"):
                cleaned = stmt.strip()
                if cleaned:
                    c.execute(cleaned)

        run_write_transaction(self._conn, _apply)

    def validate_timestamp(self, timestamp: int) -> TimestampCheckResult:
        now = self._clock()
        skew = now - float(timestamp)
        if skew > self._max_past_skew_s:
            return TimestampCheckResult(False, skew, "EXPIRED_TIMESTAMP")
        if skew < -self._max_future_skew_s:
            return TimestampCheckResult(False, skew, "FUTURE_TIMESTAMP")
        return TimestampCheckResult(True, skew, "OK")

    def check_and_record(self, timestamp: int, nonce: str) -> ReplayCheckResult:
        """Atomically verify timestamp bounds and claim a unique nonce in SQLite."""
        if not nonce or not nonce.strip():
            return ReplayCheckResult(False, "EMPTY_NONCE", nonce)

        ts_check = self.validate_timestamp(timestamp)
        if not ts_check.valid:
            return ReplayCheckResult(False, ts_check.reason, nonce)

        now_int = int(self._clock())
        expires_at = int(timestamp) + self._max_past_skew_s

        def _insert(c: sqlite3.Connection) -> bool:
            try:
                c.execute(
                    "INSERT INTO webhook_nonces (nonce, seen_at, expires_at) VALUES (?, ?, ?)",
                    (nonce, now_int, expires_at),
                )
                return True
            except sqlite3.IntegrityError:
                return False

        outcome = run_write_transaction(self._conn, _insert)
        if not outcome.value:
            return ReplayCheckResult(False, "REPLAY_DETECTED", nonce)
        return ReplayCheckResult(True, "OK", nonce, expires_at=expires_at)

    def prune_expired_nonces(
        self,
        *,
        now: int | None = None,
        batch_limit: int = 10_000,
    ) -> int:
        """Delete expired nonces in bounded batches to keep WAL growth predictable."""
        cutoff = int(self._clock()) if now is None else int(now)

        def _prune(c: sqlite3.Connection) -> int:
            cur = c.execute(
                """
                DELETE FROM webhook_nonces
                WHERE nonce IN (
                    SELECT nonce FROM webhook_nonces
                    WHERE expires_at <= ?
                    ORDER BY expires_at ASC
                    LIMIT ?
                )
                """,
                (cutoff, int(batch_limit)),
            )
            return int(cur.rowcount)

        return run_write_transaction(self._conn, _prune).value

    def count_active_nonces(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM webhook_nonces").fetchone()
        return int(row[0])


class IdempotentWebhookStore:
    """SQLite WAL idempotent event ledger, retry scheduler, and DLQ state machine."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS webhook_events (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        payload_body TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('RECEIVED', 'PROCESSING', 'COMPLETED', 'RETRY_SCHEDULED', 'DEAD_LETTER')
        ),
        attempt_count INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL,
        next_retry_at REAL,
        last_error TEXT,
        dlq_reason TEXT,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        completed_at REAL
    );

    CREATE TABLE IF NOT EXISTS delivery_attempts (
        attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL REFERENCES webhook_events(event_id) ON DELETE CASCADE,
        attempt_number INTEGER NOT NULL,
        started_at REAL NOT NULL,
        finished_at REAL NOT NULL,
        duration_ms REAL NOT NULL,
        outcome TEXT NOT NULL,
        error_message TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_webhook_events_status_retry
        ON webhook_events(status, next_retry_at, event_id);

    CREATE INDEX IF NOT EXISTS idx_webhook_events_dlq_reason
        ON webhook_events(status, dlq_reason, updated_at);

    CREATE INDEX IF NOT EXISTS idx_delivery_attempts_event
        ON delivery_attempts(event_id, attempt_id);
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        max_attempts: int = 5,
        base_backoff_s: float = 1.0,
        max_backoff_s: float = 300.0,
        jitter_fn: Callable[[float, int, str], float] = deterministic_jitter,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if base_backoff_s <= 0:
            raise ValueError("base_backoff_s must be positive")
        if max_backoff_s < base_backoff_s:
            raise ValueError("max_backoff_s must be >= base_backoff_s")
        self._conn = conn
        self._max_attempts = max_attempts
        self._base_backoff_s = base_backoff_s
        self._max_backoff_s = max_backoff_s
        self._jitter_fn = jitter_fn
        self._clock = clock
        self.init_schema()

    def init_schema(self) -> None:
        def _apply(c: sqlite3.Connection) -> None:
            for stmt in self.SCHEMA_SQL.strip().split(";"):
                cleaned = stmt.strip()
                if cleaned:
                    c.execute(cleaned)

        run_write_transaction(self._conn, _apply)

    def compute_backoff_delay(self, attempt_number: int, event_id: str) -> float:
        """Return bounded exponential backoff plus jitter for the given attempt."""
        exponent = max(0, attempt_number - 1)
        base = min(self._max_backoff_s, self._base_backoff_s * (2**exponent))
        jitter = max(0.0, self._jitter_fn(base, attempt_number, event_id))
        return min(self._max_backoff_s, base + jitter)

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> WebhookEventRecord:
        return WebhookEventRecord(
            event_id=str(row["event_id"]),
            event_type=str(row["event_type"]),
            payload_sha256=str(row["payload_sha256"]),
            payload_body=str(row["payload_body"]),
            status=WebhookStatus(str(row["status"])),
            attempt_count=int(row["attempt_count"]),
            max_attempts=int(row["max_attempts"]),
            next_retry_at=None if row["next_retry_at"] is None else float(row["next_retry_at"]),
            last_error=row["last_error"],
            dlq_reason=row["dlq_reason"],
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
            completed_at=None if row["completed_at"] is None else float(row["completed_at"]),
        )

    def ingest_event(
        self,
        event_id: str,
        event_type: str,
        payload: bytes | str | Mapping[str, Any],
    ) -> IngestResult:
        """Persist an inbound event idempotently, rejecting conflicting payload hashes."""
        if not event_id or not event_id.strip():
            raise ValueError("event_id must be non-empty")
        canonical = canonicalize_payload(payload)
        digest = payload_digest_sha256(canonical)
        body_text = canonical.decode("utf-8", errors="replace")
        now = self._clock()

        def _ingest(c: sqlite3.Connection) -> IngestResult:
            existing = c.execute(
                "SELECT payload_sha256, status FROM webhook_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                existing_digest = str(existing["payload_sha256"])
                if not hmac.compare_digest(existing_digest, digest):
                    raise PayloadMismatchError(
                        f"Event '{event_id}' already exists with a different payload digest"
                    )
                return IngestResult(
                    event_id=event_id,
                    is_duplicate=True,
                    status=WebhookStatus(str(existing["status"])),
                    payload_sha256=existing_digest,
                )

            c.execute(
                """
                INSERT INTO webhook_events (
                    event_id, event_type, payload_sha256, payload_body,
                    status, attempt_count, max_attempts, next_retry_at,
                    last_error, dlq_reason, created_at, updated_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, NULL, NULL, NULL, ?, ?, NULL)
                """,
                (
                    event_id,
                    event_type,
                    digest,
                    body_text,
                    WebhookStatus.RECEIVED.value,
                    self._max_attempts,
                    now,
                    now,
                ),
            )
            return IngestResult(
                event_id=event_id,
                is_duplicate=False,
                status=WebhookStatus.RECEIVED,
                payload_sha256=digest,
            )

        return run_write_transaction(self._conn, _ingest).value

    def claim_for_processing(self, event_id: str) -> WebhookEventRecord | None:
        """Atomically transition RECEIVED or due RETRY_SCHEDULED -> PROCESSING."""
        now = self._clock()

        def _claim(c: sqlite3.Connection) -> WebhookEventRecord | None:
            cur = c.execute(
                """
                UPDATE webhook_events
                SET status = ?,
                    attempt_count = attempt_count + 1,
                    next_retry_at = NULL,
                    updated_at = ?
                WHERE event_id = ?
                  AND (
                      status = ?
                      OR (status = ? AND (next_retry_at IS NULL OR next_retry_at <= ?))
                  )
                """,
                (
                    WebhookStatus.PROCESSING.value,
                    now,
                    event_id,
                    WebhookStatus.RECEIVED.value,
                    WebhookStatus.RETRY_SCHEDULED.value,
                    now,
                ),
            )
            if cur.rowcount == 0:
                return None
            row = c.execute(
                "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_event(row)

        return run_write_transaction(self._conn, _claim).value

    def mark_completed(self, event_id: str, started_at: float) -> WebhookEventRecord:
        """Transition PROCESSING -> COMPLETED and append a delivery_attempts audit row."""
        finished_at = self._clock()
        duration_ms = max(0.0, (finished_at - started_at) * 1000.0)

        def _complete(c: sqlite3.Connection) -> WebhookEventRecord:
            row = c.execute(
                "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if row is None:
                raise InvalidStateTransitionError(f"Unknown event_id: {event_id}")
            if row["status"] != WebhookStatus.PROCESSING.value:
                raise InvalidStateTransitionError(
                    f"Cannot complete event '{event_id}' from status {row['status']}"
                )

            c.execute(
                """
                UPDATE webhook_events
                SET status = ?,
                    last_error = NULL,
                    dlq_reason = NULL,
                    next_retry_at = NULL,
                    updated_at = ?,
                    completed_at = ?
                WHERE event_id = ?
                """,
                (WebhookStatus.COMPLETED.value, finished_at, finished_at, event_id),
            )
            c.execute(
                """
                INSERT INTO delivery_attempts (
                    event_id, attempt_number, started_at, finished_at,
                    duration_ms, outcome, error_message
                ) VALUES (?, ?, ?, ?, ?, 'SUCCEEDED', NULL)
                """,
                (event_id, int(row["attempt_count"]), started_at, finished_at, duration_ms),
            )
            updated = c.execute(
                "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_event(updated)

        return run_write_transaction(self._conn, _complete).value

    def mark_failed(
        self,
        event_id: str,
        error_message: str,
        started_at: float,
        *,
        permanent: bool = False,
    ) -> WebhookEventRecord:
        """Transition PROCESSING -> RETRY_SCHEDULED or DEAD_LETTER with full audit trail."""
        finished_at = self._clock()
        duration_ms = max(0.0, (finished_at - started_at) * 1000.0)

        def _fail(c: sqlite3.Connection) -> WebhookEventRecord:
            row = c.execute(
                "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if row is None:
                raise InvalidStateTransitionError(f"Unknown event_id: {event_id}")
            if row["status"] != WebhookStatus.PROCESSING.value:
                raise InvalidStateTransitionError(
                    f"Cannot fail event '{event_id}' from status {row['status']}"
                )

            attempt_num = int(row["attempt_count"])
            max_attempts = int(row["max_attempts"])

            if permanent or attempt_num >= max_attempts:
                new_status = WebhookStatus.DEAD_LETTER.value
                next_retry_at = None
                dlq_reason = (
                    f"PERMANENT_ERROR: {error_message}"
                    if permanent
                    else f"MAX_ATTEMPTS_EXCEEDED ({attempt_num}/{max_attempts}): {error_message}"
                )
                outcome = "FAILED_PERMANENT" if permanent else "MOVED_TO_DLQ"
            else:
                delay_s = self.compute_backoff_delay(attempt_num, event_id)
                new_status = WebhookStatus.RETRY_SCHEDULED.value
                next_retry_at = finished_at + delay_s
                dlq_reason = None
                outcome = "FAILED_RETRYABLE"

            c.execute(
                """
                UPDATE webhook_events
                SET status = ?,
                    next_retry_at = ?,
                    last_error = ?,
                    dlq_reason = ?,
                    updated_at = ?
                WHERE event_id = ?
                """,
                (new_status, next_retry_at, error_message, dlq_reason, finished_at, event_id),
            )
            c.execute(
                """
                INSERT INTO delivery_attempts (
                    event_id, attempt_number, started_at, finished_at,
                    duration_ms, outcome, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    attempt_num,
                    started_at,
                    finished_at,
                    duration_ms,
                    outcome,
                    error_message,
                ),
            )
            updated = c.execute(
                "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_event(updated)

        return run_write_transaction(self._conn, _fail).value

    def fetch_due_retries(self, limit: int = 50) -> list[WebhookEventRecord]:
        """Return RETRY_SCHEDULED events whose next_retry_at is due now."""
        now = self._clock()
        rows = self._conn.execute(
            """
            SELECT * FROM webhook_events
            WHERE status = ?
              AND next_retry_at <= ?
            ORDER BY next_retry_at ASC, event_id ASC
            LIMIT ?
            """,
            (WebhookStatus.RETRY_SCHEDULED.value, now, int(limit)),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def list_dead_letters(
        self,
        *,
        reason_contains: str | None = None,
        limit: int = 100,
    ) -> list[WebhookEventRecord]:
        """Inspect dead-lettered events with optional substring reason filtering."""
        if reason_contains:
            rows = self._conn.execute(
                """
                SELECT * FROM webhook_events
                WHERE status = ?
                  AND dlq_reason LIKE ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (WebhookStatus.DEAD_LETTER.value, f"%{reason_contains}%", int(limit)),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT * FROM webhook_events
                WHERE status = ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (WebhookStatus.DEAD_LETTER.value, int(limit)),
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def requeue_dead_letters(
        self,
        event_ids: Sequence[str] | None = None,
        *,
        reason_contains: str | None = None,
        reset_attempts: bool = True,
        limit: int = 100,
    ) -> list[str]:
        """Safely transition selected DEAD_LETTER events back to RETRY_SCHEDULED."""
        now = self._clock()

        def _requeue(c: sqlite3.Connection) -> list[str]:
            if event_ids is not None:
                if not event_ids:
                    return []
                placeholders = ", ".join("?" for _ in event_ids)
                selected_rows = c.execute(
                    f"""
                    SELECT event_id FROM webhook_events
                    WHERE status = ?
                      AND event_id IN ({placeholders})
                    ORDER BY updated_at ASC
                    LIMIT ?
                    """,
                    [WebhookStatus.DEAD_LETTER.value, *event_ids, int(limit)],
                ).fetchall()
            elif reason_contains:
                selected_rows = c.execute(
                    """
                    SELECT event_id FROM webhook_events
                    WHERE status = ?
                      AND dlq_reason LIKE ?
                    ORDER BY updated_at ASC
                    LIMIT ?
                    """,
                    (WebhookStatus.DEAD_LETTER.value, f"%{reason_contains}%", int(limit)),
                ).fetchall()
            else:
                selected_rows = c.execute(
                    """
                    SELECT event_id FROM webhook_events
                    WHERE status = ?
                    ORDER BY updated_at ASC
                    LIMIT ?
                    """,
                    (WebhookStatus.DEAD_LETTER.value, int(limit)),
                ).fetchall()

            ids = [str(r["event_id"]) for r in selected_rows]
            if not ids:
                return []

            placeholders = ", ".join("?" for _ in ids)
            if reset_attempts:
                c.execute(
                    f"""
                    UPDATE webhook_events
                    SET status = ?,
                        attempt_count = 0,
                        next_retry_at = ?,
                        dlq_reason = NULL,
                        updated_at = ?
                    WHERE status = ?
                      AND event_id IN ({placeholders})
                    """,
                    [
                        WebhookStatus.RETRY_SCHEDULED.value,
                        now,
                        now,
                        WebhookStatus.DEAD_LETTER.value,
                        *ids,
                    ],
                )
            else:
                c.execute(
                    f"""
                    UPDATE webhook_events
                    SET status = ?,
                        max_attempts = attempt_count + 1,
                        next_retry_at = ?,
                        dlq_reason = NULL,
                        updated_at = ?
                    WHERE status = ?
                      AND event_id IN ({placeholders})
                    """,
                    [
                        WebhookStatus.RETRY_SCHEDULED.value,
                        now,
                        now,
                        WebhookStatus.DEAD_LETTER.value,
                        *ids,
                    ],
                )
            return ids

        return run_write_transaction(self._conn, _requeue).value

    def get_event(self, event_id: str) -> WebhookEventRecord | None:
        row = self._conn.execute(
            "SELECT * FROM webhook_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return None if row is None else self._row_to_event(row)

    def get_delivery_attempts(self, event_id: str) -> list[DeliveryAttemptRecord]:
        rows = self._conn.execute(
            """
            SELECT * FROM delivery_attempts
            WHERE event_id = ?
            ORDER BY attempt_id ASC
            """,
            (event_id,),
        ).fetchall()
        return [
            DeliveryAttemptRecord(
                attempt_id=int(r["attempt_id"]),
                event_id=str(r["event_id"]),
                attempt_number=int(r["attempt_number"]),
                started_at=float(r["started_at"]),
                finished_at=float(r["finished_at"]),
                duration_ms=float(r["duration_ms"]),
                outcome=str(r["outcome"]),
                error_message=r["error_message"],
            )
            for r in rows
        ]

    def status_counts(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM webhook_events GROUP BY status"
        ).fetchall()
        return {str(r["status"]): int(r["cnt"]) for r in rows}


class WebhookIngestionPipeline:
    """End-to-end zero-dependency webhook verification, idempotency, and DLQ gateway."""

    def __init__(
        self,
        signature_engine: WebhookSignatureEngine,
        replay_guard: ReplayGuard,
        store: IdempotentWebhookStore,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._signer = signature_engine
        self._replay = replay_guard
        self._store = store
        self._clock = clock

    def process_inbound(
        self,
        *,
        event_id: str,
        event_type: str,
        timestamp: int,
        nonce: str,
        signature_header: str,
        payload: bytes | str | Mapping[str, Any],
        handler: Callable[[WebhookEventRecord], None],
    ) -> PipelineOutcome:
        """Verify, deduplicate, persist, execute, and DLQ-protect an inbound webhook."""
        canonical = canonicalize_payload(payload)

        sig_res = self._signer.verify(signature_header, timestamp, nonce, canonical)
        if not sig_res.valid:
            return PipelineOutcome(
                action=PipelineAction.REJECTED_SIGNATURE,
                event_id=event_id,
                status=None,
                detail=sig_res.reason,
            )

        replay_res = self._replay.check_and_record(timestamp, nonce)
        if not replay_res.accepted:
            action = (
                PipelineAction.REJECTED_REPLAY
                if replay_res.reason == "REPLAY_DETECTED"
                else PipelineAction.REJECTED_TIMESTAMP
            )
            return PipelineOutcome(
                action=action,
                event_id=event_id,
                status=None,
                detail=replay_res.reason,
            )

        try:
            ingest = self._store.ingest_event(event_id, event_type, canonical)
        except PayloadMismatchError as exc:
            return PipelineOutcome(
                action=PipelineAction.REJECTED_PAYLOAD_MISMATCH,
                event_id=event_id,
                status=None,
                detail=str(exc),
            )

        if ingest.is_duplicate and ingest.status in {
            WebhookStatus.COMPLETED,
            WebhookStatus.PROCESSING,
            WebhookStatus.DEAD_LETTER,
        }:
            return PipelineOutcome(
                action=PipelineAction.DUPLICATE_SKIPPED,
                event_id=event_id,
                status=ingest.status,
                detail=f"Duplicate event skipped in terminal/active state {ingest.status.value}",
            )

        return self._execute_claimed(event_id, handler)

    def process_due_retries(
        self,
        handler: Callable[[WebhookEventRecord], None],
        *,
        limit: int = 50,
    ) -> list[PipelineOutcome]:
        """Drain scheduled retry events (including requeued DLQ records)."""
        due_events = self._store.fetch_due_retries(limit=limit)
        outcomes: list[PipelineOutcome] = []
        for event in due_events:
            outcomes.append(self._execute_claimed(event.event_id, handler))
        return outcomes

    def _execute_claimed(
        self,
        event_id: str,
        handler: Callable[[WebhookEventRecord], None],
    ) -> PipelineOutcome:
        claimed = self._store.claim_for_processing(event_id)
        if claimed is None:
            current = self._store.get_event(event_id)
            return PipelineOutcome(
                action=PipelineAction.DUPLICATE_SKIPPED,
                event_id=event_id,
                status=None if current is None else current.status,
                detail="Event not eligible for processing right now",
                attempt_count=0 if current is None else current.attempt_count,
            )

        started_at = self._clock()
        try:
            handler(claimed)
        except PermanentWebhookError as exc:
            updated = self._store.mark_failed(
                event_id, str(exc), started_at, permanent=True
            )
            return PipelineOutcome(
                action=PipelineAction.DEAD_LETTERED,
                event_id=event_id,
                status=updated.status,
                detail=updated.dlq_reason or str(exc),
                attempt_count=updated.attempt_count,
            )
        except Exception as exc:
            updated = self._store.mark_failed(
                event_id, f"{type(exc).__name__}: {exc}", started_at, permanent=False
            )
            action = (
                PipelineAction.DEAD_LETTERED
                if updated.status == WebhookStatus.DEAD_LETTER
                else PipelineAction.RETRY_SCHEDULED
            )
            return PipelineOutcome(
                action=action,
                event_id=event_id,
                status=updated.status,
                detail=updated.dlq_reason or updated.last_error or str(exc),
                attempt_count=updated.attempt_count,
            )

        completed = self._store.mark_completed(event_id, started_at)
        return PipelineOutcome(
            action=PipelineAction.PROCESSED,
            event_id=event_id,
            status=completed.status,
            detail="OK",
            attempt_count=completed.attempt_count,
        )


__all__ = [
    "DeliveryAttemptRecord",
    "IdempotentWebhookStore",
    "IngestResult",
    "InvalidStateTransitionError",
    "PayloadMismatchError",
    "PermanentWebhookError",
    "PipelineAction",
    "PipelineOutcome",
    "ReplayCheckResult",
    "ReplayGuard",
    "SignatureVerificationResult",
    "TimestampCheckResult",
    "WebhookError",
    "WebhookEventRecord",
    "WebhookIngestionPipeline",
    "WebhookSignatureEngine",
    "WebhookStatus",
    "canonicalize_payload",
    "deterministic_jitter",
    "payload_digest_sha256",
]
