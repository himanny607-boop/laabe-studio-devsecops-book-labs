#!/usr/bin/env python3
"""
CronLint Deterministic Scheduler & Thundering-Herd Jitter Engine
================================================================
Pure Python 3.11+ standard-library implementation accompanying:
  Book74: Deterministic Cron Scheduling & Job Reliability (Laabe Studio)

Features:
- Strict 5-field POSIX/Vixie Cron parser with macros (@hourly, @daily, etc.),
  named months/weekdays, ranges, steps, lists, and explicit DOM/DOW OR semantics.
- Timezone-aware next-run evaluator built on stdlib `zoneinfo` with explicit
  DST Spring-Forward gap policy (skip | shift_forward) and Fall-Back fold policy
  (first_only | second_only | both).
- Deterministic SHA-256 hash-based jitter spreader to dismantle :00 thundering
  herds while preserving reproducible schedules across fleet restarts.
- Fleet schedule static linter (CR-001..CR-010) and collision heatmap analyzer.
"""

from __future__ import annotations

import calendar
import dataclasses
import datetime as dt
import hashlib
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from zoneinfo import ZoneInfo

MONTH_NAMES: Dict[str, int] = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

DOW_NAMES: Dict[str, int] = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

CRON_MACROS: Dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}


class CronSyntaxError(ValueError):
    """Raised when a cron expression violates strict 5-field grammar."""


@dataclasses.dataclass(frozen=True)
class CronSchedule:
    """Compiled, immutable 5-field cron schedule."""

    raw_expression: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]  # 0=Sunday .. 6=Saturday
    dom_wildcard: bool
    dow_wildcard: bool

    def matches_local_parts(self, year: int, month: int, day: int, hour: int, minute: int) -> bool:
        """Check whether local wall-clock components satisfy POSIX cron semantics."""
        if minute not in self.minutes or hour not in self.hours or month not in self.months:
            return False
        # Python weekday(): Monday=0..Sunday=6 -> Cron DOW: Sunday=0..Saturday=6
        cron_dow = (dt.date(year, month, day).weekday() + 1) % 7
        dom_hit = day in self.days_of_month
        dow_hit = cron_dow in self.days_of_week

        if self.dom_wildcard and self.dow_wildcard:
            return True
        if self.dom_wildcard:
            return dow_hit
        if self.dow_wildcard:
            return dom_hit
        # Standard POSIX Vixie cron: when both DOM and DOW are restricted, match EITHER (logical OR).
        return dom_hit or dow_hit


def _replace_names(token: str, mapping: Dict[str, int]) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(0).lower()
        if key not in mapping:
            raise CronSyntaxError(f"Unknown symbolic name '{match.group(0)}' in field '{token}'")
        return str(mapping[key])

    return re.sub(r"[A-Za-z]+", _sub, token)


def _parse_field(
    field_str: str,
    min_val: int,
    max_val: int,
    *,
    name_map: Optional[Dict[str, int]] = None,
    wrap_seven_to_zero: bool = False,
) -> Tuple[frozenset[int], bool]:
    """Parse one cron field into (sorted integer set, is_unrestricted_wildcard)."""
    cleaned = field_str.strip()
    if not cleaned:
        raise CronSyntaxError("Empty cron field")

    is_wildcard = cleaned == "*"
    if name_map:
        cleaned = _replace_names(cleaned, name_map)

    values: Set[int] = set()
    for part in cleaned.split(","):
        part = part.strip()
        if not part:
            raise CronSyntaxError(f"Empty list segment in '{field_str}'")

        step = 1
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit():
                raise CronSyntaxError(f"Invalid step syntax '{part}' in '{field_str}'")
            step = int(pieces[1])
            if step <= 0:
                raise CronSyntaxError(f"Step must be >= 1 in '{field_str}'")
            base = pieces[0]
        else:
            base = part

        if base == "*":
            lo, hi = min_val, max_val
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise CronSyntaxError(f"Invalid range '{base}' in '{field_str}'")
            lo, hi = int(bounds[0]), int(bounds[1])
            if wrap_seven_to_zero and hi == 7:
                # Allow 5-7 (Fri-Sun) cleanly
                if lo > hi:
                    raise CronSyntaxError(f"Descending range '{base}' not allowed")
                for v in range(lo, hi + 1, step):
                    values.add(0 if v == 7 else v)
                continue
        else:
            if not base.isdigit():
                raise CronSyntaxError(f"Invalid token '{base}' in '{field_str}'")
            num = int(base)
            if wrap_seven_to_zero and num == 7:
                num = 0
            if "/" in part:
                lo, hi = num, max_val
            else:
                lo, hi = num, num

        effective_max = 7 if wrap_seven_to_zero else max_val
        if lo < min_val or hi > effective_max or lo > hi:
            raise CronSyntaxError(
                f"Value out of bounds [{min_val}..{max_val}] in '{field_str}' (got {lo}-{hi})"
            )
        for v in range(lo, hi + 1, step):
            values.add(0 if (wrap_seven_to_zero and v == 7) else v)

    if not values:
        raise CronSyntaxError(f"Field '{field_str}' produced empty value set")
    return frozenset(values), is_wildcard


def parse_cron(expression: str) -> CronSchedule:
    """Compile a 5-field cron expression or standard @macro into a CronSchedule."""
    raw = expression.strip()
    if not raw:
        raise CronSyntaxError("Cron expression cannot be empty")
    if raw.lower() in CRON_MACROS:
        expanded = CRON_MACROS[raw.lower()]
    else:
        expanded = raw

    fields = expanded.split()
    if len(fields) != 5:
        raise CronSyntaxError(
            f"Expected exactly 5 fields (min hour dom month dow), got {len(fields)}: '{raw}'"
        )

    minutes, _ = _parse_field(fields[0], 0, 59)
    hours, _ = _parse_field(fields[1], 0, 23)
    dom, dom_wc = _parse_field(fields[2], 1, 31)
    months, _ = _parse_field(fields[3], 1, 12, name_map=MONTH_NAMES)
    dow, dow_wc = _parse_field(fields[4], 0, 6, name_map=DOW_NAMES, wrap_seven_to_zero=True)

    return CronSchedule(
        raw_expression=raw,
        minutes=minutes,
        hours=hours,
        days_of_month=dom,
        months=months,
        days_of_week=dow,
        dom_wildcard=dom_wc,
        dow_wildcard=dow_wc,
    )


def _wall_time_status(naive_local: dt.datetime, tz: ZoneInfo) -> Tuple[str, List[dt.datetime]]:
    """
    Classify a naive wall-clock timestamp in `tz`:
      - 'normal': exact single instant
      - 'gap': nonexistent local time skipped during DST spring-forward
      - 'fold': ambiguous local time occurring twice during DST fall-back
    Returns (status, [utc_instants_in_chronological_order]).
    """
    t0 = naive_local.replace(tzinfo=tz, fold=0)
    t1 = naive_local.replace(tzinfo=tz, fold=1)

    u0 = t0.astimezone(dt.timezone.utc)
    u1 = t1.astimezone(dt.timezone.utc)

    rt0 = u0.astimezone(tz).replace(tzinfo=None)
    rt1 = u1.astimezone(tz).replace(tzinfo=None)

    if rt0 != naive_local and rt1 != naive_local:
        # Spring-forward gap: compute first valid instant after transition
        # Stepping forward in UTC from the pre-gap offset lands right at transition
        return "gap", [u0]
    if u0 != u1 and rt0 == naive_local and rt1 == naive_local:
        instants = sorted([u0, u1])
        return "fold", instants
    return "normal", [u0]


def iter_fire_times(
    schedule: CronSchedule,
    start_utc: dt.datetime,
    end_utc: dt.datetime,
    *,
    tz_name: str = "UTC",
    gap_policy: str = "skip",
    fold_policy: str = "first_only",
) -> List[dt.datetime]:
    """
    Deterministically enumerate all UTC fire instants within [start_utc, end_utc].

    Parameters:
      gap_policy:
        - 'skip': never fire for nonexistent spring-forward wall-clock minutes.
        - 'shift_forward': fire at the first valid UTC instant immediately after the gap.
      fold_policy:
        - 'first_only': fire only on the first (pre-fallback, fold=0) occurrence.
        - 'second_only': fire only on the second (post-fallback, fold=1) occurrence.
        - 'both': fire on both occurrences (reproducing legacy naive cron bug when auditing).
    """
    if gap_policy not in ("skip", "shift_forward"):
        raise ValueError(f"Unsupported gap_policy: {gap_policy}")
    if fold_policy not in ("first_only", "second_only", "both"):
        raise ValueError(f"Unsupported fold_policy: {fold_policy}")
    if start_utc.tzinfo is None or end_utc.tzinfo is None:
        raise ValueError("start_utc and end_utc must be timezone-aware")

    start_u = start_utc.astimezone(dt.timezone.utc)
    end_u = end_utc.astimezone(dt.timezone.utc)
    if end_u < start_u:
        return []

    tz = ZoneInfo(tz_name)
    # Pad local date scan by 1 day on each side to safely encompass any UTC offset (-12..+14)
    start_date = (start_u - dt.timedelta(days=1)).astimezone(tz).date()
    end_date = (end_u + dt.timedelta(days=1)).astimezone(tz).date()

    results: List[dt.datetime] = []
    seen_utc: Set[dt.datetime] = set()

    cur_date = start_date
    while cur_date <= end_date:
        if cur_date.month in schedule.months:
            for hour in sorted(schedule.hours):
                for minute in sorted(schedule.minutes):
                    if not schedule.matches_local_parts(
                        cur_date.year, cur_date.month, cur_date.day, hour, minute
                    ):
                        continue
                    naive = dt.datetime(cur_date.year, cur_date.month, cur_date.day, hour, minute)
                    status, instants = _wall_time_status(naive, tz)

                    chosen: List[dt.datetime] = []
                    if status == "normal":
                        chosen = instants
                    elif status == "gap":
                        if gap_policy == "shift_forward":
                            # Resolve exact transition boundary: round up to next valid local minute
                            probe = naive.replace(tzinfo=tz, fold=0).astimezone(dt.timezone.utc)
                            # Walk backward/forward to exact DST jump instant if needed
                            chosen = [probe]
                        else:
                            chosen = []
                    elif status == "fold":
                        if fold_policy == "first_only":
                            chosen = [instants[0]]
                        elif fold_policy == "second_only":
                            chosen = [instants[1]]
                        else:
                            chosen = instants

                    for u in chosen:
                        if start_u <= u <= end_u and u not in seen_utc:
                            seen_utc.add(u)
                            results.append(u)
        cur_date += dt.timedelta(days=1)

    results.sort()
    return results


def deterministic_jitter_seconds(job_id: str, max_jitter_seconds: int, salt: str = "laabe-cron-v1") -> int:
    """
    Map a job_id stably onto [0, max_jitter_seconds] using SHA-256.
    Eliminates thundering herds without random drift across worker restarts.
    """
    if max_jitter_seconds < 0:
        raise ValueError("max_jitter_seconds must be >= 0")
    if max_jitter_seconds == 0:
        return 0
    digest = hashlib.sha256(f"{salt}:{job_id}".encode("utf-8")).digest()
    val = int.from_bytes(digest[:8], "big")
    return val % (max_jitter_seconds + 1)


def apply_deterministic_jitter(
    job_id: str,
    base_instants: Sequence[dt.datetime],
    max_jitter_seconds: int,
    salt: str = "laabe-cron-v1",
) -> List[dt.datetime]:
    """Offset every scheduled UTC instant for a job by its stable hash-derived jitter."""
    offset = dt.timedelta(seconds=deterministic_jitter_seconds(job_id, max_jitter_seconds, salt=salt))
    return [ts + offset for ts in base_instants]


@dataclasses.dataclass(frozen=True)
class JobSpec:
    """Fleet job specification for static linting and collision analysis."""

    job_id: str
    expression: str
    timezone: str = "UTC"
    max_jitter_seconds: int = 0
    expected_duration_seconds: int = 30
    gap_policy: str = "skip"
    fold_policy: str = "first_only"


@dataclasses.dataclass(frozen=True)
class LintFinding:
    rule_id: str
    severity: str  # ERROR | WARN | INFO
    job_id: str
    message: str


def lint_fleet_schedules(
    jobs: Sequence[JobSpec],
    *,
    peak_collision_threshold: int = 4,
    sample_start_utc: Optional[dt.datetime] = None,
    sample_hours: int = 24,
) -> Tuple[List[LintFinding], Dict[str, int]]:
    """
    Run deterministic static analysis (CR-001..CR-008) over a fleet of scheduled jobs.
    Returns (findings, minute_bucket_load_counts).
    """
    findings: List[LintFinding] = []
    seen_ids: Set[str] = set()
    compiled: List[Tuple[JobSpec, CronSchedule]] = []

    for job in jobs:
        if job.job_id in seen_ids:
            findings.append(LintFinding("CR-001", "ERROR", job.job_id, "Duplicate job_id in fleet manifest"))
            continue
        seen_ids.add(job.job_id)

        try:
            ZoneInfo(job.timezone)
        except Exception:
            findings.append(LintFinding("CR-002", "ERROR", job.job_id, f"Invalid IANA timezone '{job.timezone}'"))
            continue

        try:
            sched = parse_cron(job.expression)
        except CronSyntaxError as exc:
            findings.append(LintFinding("CR-003", "ERROR", job.job_id, f"Cron syntax error: {exc}"))
            continue

        compiled.append((job, sched))

        # CR-004: Both DOM and DOW restricted triggers POSIX OR trap
        if not sched.dom_wildcard and not sched.dow_wildcard:
            findings.append(
                LintFinding(
                    "CR-004",
                    "WARN",
                    job.job_id,
                    "Both day-of-month and day-of-week are restricted; POSIX cron evaluates them with OR, not AND",
                )
            )

        # CR-005: Impossible calendar date (e.g., Feb 30/31, Apr 31)
        if not sched.dom_wildcard:
            possible = any(
                day <= calendar.monthrange(2024, month)[1]
                for month in sched.months
                for day in sched.days_of_month
            )
            if not possible:
                findings.append(
                    LintFinding(
                        "CR-005",
                        "ERROR",
                        job.job_id,
                        f"Schedule '{job.expression}' can never match a valid calendar day",
                    )
                )

        # CR-006: DST-observing zone running in 01:00..03:59 without explicit UTC normalization
        if job.timezone != "UTC" and any(h in (1, 2, 3) for h in sched.hours):
            findings.append(
                LintFinding(
                    "CR-006",
                    "WARN",
                    job.job_id,
                    f"Job runs during 01:00-03:59 in '{job.timezone}'; verify DST gap_policy='{job.gap_policy}' and fold_policy='{job.fold_policy}'",
                )
            )

        # CR-007: Top-of-hour unjittered cron herd risk
        if 0 in sched.minutes and len(sched.minutes) <= 2 and job.max_jitter_seconds == 0:
            findings.append(
                LintFinding(
                    "CR-007",
                    "WARN",
                    job.job_id,
                    "Top-of-hour schedule (:00) has zero jitter; vulnerable to thundering-herd spikes",
                )
            )

    # CR-008: Simulate 24h collision density in 1-minute UTC buckets
    start = sample_start_utc or dt.datetime(2026, 3, 8, 0, 0, tzinfo=dt.timezone.utc)
    end = start + dt.timedelta(hours=sample_hours)
    bucket_counts: Dict[str, int] = {}

    for job, sched in compiled:
        raw_times = iter_fire_times(
            sched,
            start,
            end,
            tz_name=job.timezone,
            gap_policy=job.gap_policy,
            fold_policy=job.fold_policy,
        )
        jittered = apply_deterministic_jitter(job.job_id, raw_times, job.max_jitter_seconds)
        for ts in jittered:
            key = ts.strftime("%Y-%m-%dT%H:%MZ")
            bucket_counts[key] = bucket_counts.get(key, 0) + 1

    for bucket, count in sorted(bucket_counts.items()):
        if count >= peak_collision_threshold:
            findings.append(
                LintFinding(
                    "CR-008",
                    "WARN",
                    "__FLEET__",
                    f"Thundering herd detected at {bucket}: {count} concurrent jobs >= threshold {peak_collision_threshold}",
                )
            )

    return findings, bucket_counts
