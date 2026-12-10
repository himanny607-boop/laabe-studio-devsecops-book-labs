#!/usr/bin/env python3
"""
Comprehensive 44-Test Verification Suite for Book74:
  Deterministic Cron Scheduling & Job Reliability (Laabe Studio)

Run with:
  python3 -B -m unittest discover -s . -p "test_*.py" -v
"""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path

from cronlint_scheduler_engine import (
    CronSyntaxError,
    JobSpec,
    apply_deterministic_jitter,
    deterministic_jitter_seconds,
    iter_fire_times,
    lint_fleet_schedules,
    parse_cron,
)
from idempotent_job_reliability import (
    ExecutionRecord,
    IdempotentLeaseStore,
    StaleFencingTokenError,
    compute_backoff_full_jitter,
    evaluate_job_slo,
    execute_idempotent_job,
)


class TestCronParser(unittest.TestCase):
    def test_01_basic_wildcards(self) -> None:
        s = parse_cron("* * * * *")
        self.assertEqual(len(s.minutes), 60)
        self.assertEqual(len(s.hours), 24)
        self.assertTrue(s.dom_wildcard and s.dow_wildcard)

    def test_02_step_and_range_fields(self) -> None:
        s = parse_cron("*/15 9-17 * * 1-5")
        self.assertEqual(s.minutes, frozenset({0, 15, 30, 45}))
        self.assertEqual(s.hours, frozenset(range(9, 18)))
        self.assertEqual(s.days_of_week, frozenset({1, 2, 3, 4, 5}))

    def test_03_named_months_and_weekdays(self) -> None:
        s = parse_cron("30 8 1 JAN,JUN,DEC MON-FRI")
        self.assertEqual(s.months, frozenset({1, 6, 12}))
        self.assertEqual(s.days_of_week, frozenset({1, 2, 3, 4, 5}))

    def test_04_sunday_as_seven_wraps_to_zero(self) -> None:
        s = parse_cron("0 12 * * 7")
        self.assertEqual(s.days_of_week, frozenset({0}))

    def test_05_friday_to_sunday_range_5_7(self) -> None:
        s = parse_cron("0 12 * * 5-7")
        self.assertEqual(s.days_of_week, frozenset({5, 6, 0}))

    def test_06_standard_macros(self) -> None:
        self.assertEqual(parse_cron("@daily").hours, frozenset({0}))
        self.assertEqual(parse_cron("@hourly").minutes, frozenset({0}))
        self.assertEqual(parse_cron("@weekly").days_of_week, frozenset({0}))
        self.assertEqual(parse_cron("@monthly").days_of_month, frozenset({1}))
        self.assertEqual(parse_cron("@yearly").months, frozenset({1}))

    def test_07_step_with_start_offset(self) -> None:
        s = parse_cron("5/20 * * * *")
        self.assertEqual(s.minutes, frozenset({5, 25, 45}))

    def test_08_posix_dom_dow_or_semantics(self) -> None:
        # 15th of month OR Monday
        s = parse_cron("0 9 15 * 1")
        # 2026-06-15 is Monday (both match)
        self.assertTrue(s.matches_local_parts(2026, 6, 15, 9, 0))
        # 2026-06-08 is Monday (DOW only -> matches via OR)
        self.assertTrue(s.matches_local_parts(2026, 6, 8, 9, 0))
        # 2026-07-15 is Wednesday (DOM only -> matches via OR)
        self.assertTrue(s.matches_local_parts(2026, 7, 15, 9, 0))
        # 2026-07-16 is Thursday (neither)
        self.assertFalse(s.matches_local_parts(2026, 7, 16, 9, 0))

    def test_09_reject_wrong_field_count(self) -> None:
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 * * *")
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 0 * * * *")

    def test_10_reject_out_of_bounds_values(self) -> None:
        with self.assertRaises(CronSyntaxError):
            parse_cron("60 * * * *")
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 24 * * *")
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 0 0 * *")
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 0 * 13 *")

    def test_11_reject_zero_step_and_bad_names(self) -> None:
        with self.assertRaises(CronSyntaxError):
            parse_cron("*/0 * * * *")
        with self.assertRaises(CronSyntaxError):
            parse_cron("0 0 * FOO *")

    def test_12_reject_empty_expression_and_descending_range(self) -> None:
        with self.assertRaises(CronSyntaxError):
            parse_cron("   ")
        with self.assertRaises(CronSyntaxError):
            parse_cron("30-10 * * * *")


class TestDSTAndScheduleEvaluator(unittest.TestCase):
    def test_13_utc_hourly_exact_count(self) -> None:
        s = parse_cron("0 * * * *")
        start = dt.datetime(2026, 1, 1, 0, 0, tzinfo=dt.timezone.utc)
        end = dt.datetime(2026, 1, 1, 5, 0, tzinfo=dt.timezone.utc)
        runs = iter_fire_times(s, start, end, tz_name="UTC")
        self.assertEqual(len(runs), 6)

    def test_14_leap_year_feb_29_fires_in_2028_not_2026(self) -> None:
        s = parse_cron("0 6 29 2 *")
        runs_2026 = iter_fire_times(
            s,
            dt.datetime(2026, 2, 28, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 3, 2, 0, 0, tzinfo=dt.timezone.utc),
        )
        runs_2028 = iter_fire_times(
            s,
            dt.datetime(2028, 2, 28, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2028, 3, 2, 0, 0, tzinfo=dt.timezone.utc),
        )
        self.assertEqual(runs_2026, [])
        self.assertEqual(runs_2028, [dt.datetime(2028, 2, 29, 6, 0, tzinfo=dt.timezone.utc)])

    def test_15_dst_spring_forward_gap_skip_us_eastern(self) -> None:
        # 2026-03-08 02:30 does not exist in America/New_York (clocks jump 02:00 -> 03:00)
        s = parse_cron("30 2 * * *")
        runs = iter_fire_times(
            s,
            dt.datetime(2026, 3, 8, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 3, 9, 0, 0, tzinfo=dt.timezone.utc),
            tz_name="America/New_York",
            gap_policy="skip",
        )
        self.assertEqual(runs, [])

    def test_16_dst_spring_forward_gap_shift_forward_us_eastern(self) -> None:
        s = parse_cron("30 2 * * *")
        runs = iter_fire_times(
            s,
            dt.datetime(2026, 3, 8, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 3, 9, 0, 0, tzinfo=dt.timezone.utc),
            tz_name="America/New_York",
            gap_policy="shift_forward",
        )
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0], dt.datetime(2026, 3, 8, 7, 30, tzinfo=dt.timezone.utc))

    def test_17_dst_fall_back_fold_first_only_us_eastern(self) -> None:
        # 2026-11-01 01:30 occurs twice in America/New_York: 05:30Z (EDT) and 06:30Z (EST)
        s = parse_cron("30 1 * * *")
        runs = iter_fire_times(
            s,
            dt.datetime(2026, 11, 1, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 11, 2, 0, 0, tzinfo=dt.timezone.utc),
            tz_name="America/New_York",
            fold_policy="first_only",
        )
        self.assertEqual(runs, [dt.datetime(2026, 11, 1, 5, 30, tzinfo=dt.timezone.utc)])

    def test_18_dst_fall_back_fold_second_only_us_eastern(self) -> None:
        s = parse_cron("30 1 * * *")
        runs = iter_fire_times(
            s,
            dt.datetime(2026, 11, 1, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 11, 2, 0, 0, tzinfo=dt.timezone.utc),
            tz_name="America/New_York",
            fold_policy="second_only",
        )
        self.assertEqual(runs, [dt.datetime(2026, 11, 1, 6, 30, tzinfo=dt.timezone.utc)])

    def test_19_dst_fall_back_fold_both_audits_double_fire(self) -> None:
        s = parse_cron("30 1 * * *")
        runs = iter_fire_times(
            s,
            dt.datetime(2026, 11, 1, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 11, 2, 0, 0, tzinfo=dt.timezone.utc),
            tz_name="America/New_York",
            fold_policy="both",
        )
        self.assertEqual(
            runs,
            [
                dt.datetime(2026, 11, 1, 5, 30, tzinfo=dt.timezone.utc),
                dt.datetime(2026, 11, 1, 6, 30, tzinfo=dt.timezone.utc),
            ],
        )

    def test_20_dst_europe_berlin_spring_gap_and_autumn_fold(self) -> None:
        # Europe/Berlin 2026-03-29 jumps 02:00 -> 03:00; 2026-10-25 repeats 02:00..02:59
        s = parse_cron("15 2 * * *")
        spring = iter_fire_times(
            s,
            dt.datetime(2026, 3, 29, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 3, 29, 23, 59, tzinfo=dt.timezone.utc),
            tz_name="Europe/Berlin",
            gap_policy="skip",
        )
        autumn = iter_fire_times(
            s,
            dt.datetime(2026, 10, 25, 0, 0, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 10, 25, 23, 59, tzinfo=dt.timezone.utc),
            tz_name="Europe/Berlin",
            fold_policy="both",
        )
        self.assertEqual(spring, [])
        self.assertEqual(len(autumn), 2)

    def test_21_naive_datetime_rejected_for_window(self) -> None:
        s = parse_cron("0 * * * *")
        with self.assertRaises(ValueError):
            iter_fire_times(s, dt.datetime(2026, 1, 1, 0, 0), dt.datetime(2026, 1, 1, 2, 0))

    def test_22_invalid_policies_and_reversed_window(self) -> None:
        s = parse_cron("0 * * * *")
        t1 = dt.datetime(2026, 1, 2, 0, 0, tzinfo=dt.timezone.utc)
        t0 = dt.datetime(2026, 1, 1, 0, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(iter_fire_times(s, t1, t0), [])
        with self.assertRaises(ValueError):
            iter_fire_times(s, t0, t1, gap_policy="magic")
        with self.assertRaises(ValueError):
            iter_fire_times(s, t0, t1, fold_policy="magic")


class TestDeterministicJitterAndLinter(unittest.TestCase):
    def test_23_jitter_is_reproducible_and_bounded(self) -> None:
        j1 = deterministic_jitter_seconds("billing-sync", 300)
        j2 = deterministic_jitter_seconds("billing-sync", 300)
        self.assertEqual(j1, j2)
        self.assertTrue(0 <= j1 <= 300)
        self.assertEqual(deterministic_jitter_seconds("billing-sync", 0), 0)

    def test_24_jitter_disperses_thundering_herd(self) -> None:
        # 50 jobs scheduled at :00 spread across a 600-second window should sharply reduce peak per-minute density
        base = [dt.datetime(2026, 5, 1, 0, 0, tzinfo=dt.timezone.utc)]
        buckets = {}
        for i in range(50):
            ts = apply_deterministic_jitter(f"tenant-sync-{i:03d}", base, 600)[0]
            key = ts.strftime("%H:%M")
            buckets[key] = buckets.get(key, 0) + 1
        self.assertLess(max(buckets.values()), 15)
        self.assertGreaterEqual(len(buckets), 7)

    def test_25_negative_jitter_rejected(self) -> None:
        with self.assertRaises(ValueError):
            deterministic_jitter_seconds("bad", -5)

    def test_26_linter_catches_duplicate_ids_and_bad_tz(self) -> None:
        jobs = [
            JobSpec("dup-job", "0 * * * *", "UTC", 60),
            JobSpec("dup-job", "5 * * * *", "UTC", 60),
            JobSpec("bad-tz", "0 * * * *", "Mars/Olympus", 60),
            JobSpec("bad-syntax", "99 * * * *", "UTC", 60),
        ]
        findings, _ = lint_fleet_schedules(jobs)
        codes = {f.rule_id for f in findings}
        self.assertTrue({"CR-001", "CR-002", "CR-003"}.issubset(codes))

    def test_27_linter_catches_dom_dow_or_and_impossible_date(self) -> None:
        jobs = [
            JobSpec("or-trap", "0 9 15 * 1", "UTC", 30),
            JobSpec("feb-31", "0 9 31 2 *", "UTC", 30),
        ]
        findings, _ = lint_fleet_schedules(jobs)
        codes = {f.rule_id for f in findings}
        self.assertIn("CR-004", codes)
        self.assertIn("CR-005", codes)

    def test_28_linter_catches_dst_risk_and_top_of_hour_herd(self) -> None:
        jobs = [
            JobSpec(f"herd-{i}", "0 2 * * *", "America/New_York", max_jitter_seconds=0)
            for i in range(5)
        ]
        findings, buckets = lint_fleet_schedules(
            jobs,
            peak_collision_threshold=4,
            sample_start_utc=dt.datetime(2026, 1, 10, 0, 0, tzinfo=dt.timezone.utc),
        )
        codes = {f.rule_id for f in findings}
        self.assertIn("CR-006", codes)
        self.assertIn("CR-007", codes)
        self.assertIn("CR-008", codes)
        self.assertGreaterEqual(max(buckets.values()), 5)

    def test_29_linter_clean_when_jittered_and_utc(self) -> None:
        jobs = [
            JobSpec(f"clean-{i}", f"{(i * 7) % 60} * * * *", "UTC", max_jitter_seconds=180)
            for i in range(6)
        ]
        findings, _ = lint_fleet_schedules(jobs, peak_collision_threshold=4)
        self.assertEqual([f for f in findings if f.severity == "ERROR"], [])


class TestIdempotentLeaseFencingAndSLO(unittest.TestCase):
    def setUp(self) -> None:
        self.store = IdempotentLeaseStore(":memory:")

    def tearDown(self) -> None:
        self.store.close()

    def test_30_lease_acquire_blocks_second_worker(self) -> None:
        l1 = self.store.acquire_lease("job:A", "worker-1", ttl_seconds=30.0, now_ts=1000.0)
        self.assertIsNotNone(l1)
        self.assertEqual(l1.fencing_token, 1)
        l2 = self.store.acquire_lease("job:A", "worker-2", ttl_seconds=30.0, now_ts=1010.0)
        self.assertIsNone(l2)

    def test_31_expired_lease_takeover_increments_fencing_token(self) -> None:
        l1 = self.store.acquire_lease("job:A", "worker-1", ttl_seconds=30.0, now_ts=1000.0)
        assert l1 is not None
        l2 = self.store.acquire_lease("job:A", "worker-2", ttl_seconds=30.0, now_ts=1030.0)
        assert l2 is not None
        self.assertEqual(l2.fencing_token, 2)
        self.assertEqual(l2.owner_id, "worker-2")

    def test_32_release_preserves_monotonic_fencing_counter(self) -> None:
        l1 = self.store.acquire_lease("job:B", "worker-1", ttl_seconds=30.0, now_ts=1000.0)
        assert l1 is not None
        self.assertTrue(self.store.release_lease(l1))
        l2 = self.store.acquire_lease("job:B", "worker-2", ttl_seconds=30.0, now_ts=1001.0)
        assert l2 is not None
        self.assertEqual(l2.fencing_token, 2)

    def test_33_renew_lease_succeeds_for_owner_fails_after_expiry(self) -> None:
        l1 = self.store.acquire_lease("job:C", "worker-1", ttl_seconds=20.0, now_ts=1000.0)
        assert l1 is not None
        renewed = self.store.renew_lease(l1, ttl_seconds=20.0, now_ts=1015.0)
        assert renewed is not None
        self.assertEqual(renewed.expires_at, 1035.0)
        # Cannot renew after expiration
        self.assertIsNone(self.store.renew_lease(renewed, ttl_seconds=20.0, now_ts=1040.0))

    def test_34_fencing_guard_rejects_zombie_worker(self) -> None:
        self.store.guard_fenced_write("ledger:eu", fencing_token=5)
        # Higher or equal token passes
        self.store.guard_fenced_write("ledger:eu", fencing_token=5)
        self.store.guard_fenced_write("ledger:eu", fencing_token=6)
        # Zombie worker with stale token 4 is blocked
        with self.assertRaises(StaleFencingTokenError):
            self.store.guard_fenced_write("ledger:eu", fencing_token=4)

    def test_35_idempotent_job_executes_once_and_deduplicates_replay(self) -> None:
        calls = {"count": 0}

        def handler(payload, token):
            calls["count"] += 1
            return {"processed": payload["batch"], "token": token}

        rec1, dedup1, _ = execute_idempotent_job(
            self.store,
            job_id="invoice-close",
            owner_id="w1",
            scheduled_ts=1700000000.0,
            now_ts=1700000001.0,
            payload={"batch": "2026-04"},
            handler=handler,
        )
        rec2, dedup2, _ = execute_idempotent_job(
            self.store,
            job_id="invoice-close",
            owner_id="w2",
            scheduled_ts=1700000000.0,
            now_ts=1700000005.0,
            payload={"batch": "2026-04"},
            handler=handler,
        )
        self.assertFalse(dedup1)
        self.assertTrue(dedup2)
        self.assertEqual(calls["count"], 1)
        self.assertEqual(rec1.result_json, rec2.result_json)

    def test_36_transient_failure_recovers_with_backoff(self) -> None:
        state = {"tries": 0}

        def flaky_handler(payload, token):
            state["tries"] += 1
            if state["tries"] < 3:
                raise ConnectionError("upstream timeout")
            return {"ok": True}

        rec, dedup, delays = execute_idempotent_job(
            self.store,
            job_id="webhook-flush",
            owner_id="w1",
            scheduled_ts=1700001000.0,
            now_ts=1700001000.5,
            payload={"shard": 1},
            handler=flaky_handler,
            max_attempts=4,
            base_delay_sec=2.0,
        )
        self.assertFalse(dedup)
        self.assertEqual(rec.status, "SUCCEEDED")
        self.assertEqual(rec.attempt, 3)
        self.assertEqual(len(delays), 2)
        self.assertEqual(self.store.list_pending_dlq(), [])

    def test_37_permanent_failure_routes_to_dlq_and_replay_marks_done(self) -> None:
        def broken_handler(payload, token):
            raise ValueError("corrupted schema")

        rec, _, delays = execute_idempotent_job(
            self.store,
            job_id="etl-parse",
            owner_id="w1",
            scheduled_ts=1700002000.0,
            now_ts=1700002001.0,
            payload={"file": "bad.csv"},
            handler=broken_handler,
            max_attempts=3,
        )
        self.assertEqual(rec.status, "DEAD_LETTER")
        self.assertEqual(len(delays), 2)
        dlq = self.store.list_pending_dlq()
        self.assertEqual(len(dlq), 1)
        self.assertEqual(dlq[0]["job_id"], "etl-parse")
        self.store.mark_dlq_replayed(dlq[0]["dlq_id"])
        self.assertEqual(self.store.list_pending_dlq(), [])

    def test_38_backoff_full_jitter_bounds_and_determinism(self) -> None:
        d1 = compute_backoff_full_jitter(1, base_delay_sec=2.0, max_delay_sec=30.0, seed_key="k1")
        d1_again = compute_backoff_full_jitter(1, base_delay_sec=2.0, max_delay_sec=30.0, seed_key="k1")
        d5 = compute_backoff_full_jitter(5, base_delay_sec=2.0, max_delay_sec=10.0, seed_key="k1")
        self.assertEqual(d1, d1_again)
        self.assertTrue(0.0 <= d1 <= 2.0)
        self.assertTrue(0.0 <= d5 <= 10.0)
        with self.assertRaises(ValueError):
            compute_backoff_full_jitter(0)

    def test_39_file_backed_sqlite_wal_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "leases.sqlite3"
            s1 = IdempotentLeaseStore(db_file)
            l1 = s1.acquire_lease("job:disk", "node-a", ttl_seconds=60.0, now_ts=500.0)
            assert l1 is not None
            s1.close()

            s2 = IdempotentLeaseStore(db_file)
            self.assertIsNone(s2.acquire_lease("job:disk", "node-b", ttl_seconds=60.0, now_ts=510.0))
            l2 = s2.acquire_lease("job:disk", "node-b", ttl_seconds=60.0, now_ts=565.0)
            assert l2 is not None
            self.assertEqual(l2.fencing_token, 2)
            s2.close()

    def test_40_slo_report_healthy_fleet(self) -> None:
        recs = [
            ExecutionRecord(
                idempotency_key=f"k{i}",
                job_id="sync",
                status="SUCCEEDED",
                fencing_token=i + 1,
                scheduled_ts=1000.0 + i * 60,
                started_ts=1000.0 + i * 60 + (0.2 * (i % 5)),
                finished_ts=1002.0 + i * 60,
                attempt=1,
                result_json="{}",
                error_message="",
            )
            for i in range(100)
        ]
        rep = evaluate_job_slo(recs, slo_target=0.99, on_time_lag_budget_sec=2.0)
        self.assertEqual(rep.success_rate, 1.0)
        self.assertEqual(rep.on_time_rate, 1.0)
        self.assertEqual(rep.alert_state, "OK")
        self.assertEqual(rep.error_budget_remaining, 1.0)

    def test_41_slo_report_warn_and_critical_burn_rates(self) -> None:
        def _mk(n_total: int, n_fail: int) -> list[ExecutionRecord]:
            out = []
            for i in range(n_total):
                st = "DEAD_LETTER" if i < n_fail else "SUCCEEDED"
                out.append(
                    ExecutionRecord(
                        f"k{i}", "billing", st, 1, 1000.0 + i, 1001.0 + i, 1002.0 + i, 1, "{}", "err" if st != "SUCCEEDED" else ""
                    )
                )
            return out

        # SLO 0.99 -> error budget 1%. 3% failure => burn rate 3.0 -> WARN_BURN
        rep_warn = evaluate_job_slo(_mk(100, 3), slo_target=0.99)
        self.assertEqual(rep_warn.alert_state, "WARN_BURN")
        self.assertAlmostEqual(rep_warn.burn_rate, 3.0, places=2)

        # SLO 0.99 -> error budget 1%. 8% failure => burn rate 8.0 -> CRITICAL_BURN
        rep_crit = evaluate_job_slo(_mk(100, 8), slo_target=0.99)
        self.assertEqual(rep_crit.alert_state, "CRITICAL_BURN")
        self.assertAlmostEqual(rep_crit.burn_rate, 8.0, places=2)

    def test_42_slo_dispatch_lag_percentiles_exact(self) -> None:
        lags = [0.5, 1.0, 1.5, 2.0, 10.0]
        recs = [
            ExecutionRecord(f"p{i}", "j", "SUCCEEDED", 1, 100.0, 100.0 + lag, 105.0 + lag, 1, "{}", "")
            for i, lag in enumerate(lags)
        ]
        rep = evaluate_job_slo(recs, on_time_lag_budget_sec=2.0)
        self.assertAlmostEqual(rep.p50_dispatch_lag_sec, 1.5, places=4)
        self.assertAlmostEqual(rep.on_time_rate, 0.8, places=4)
        self.assertGreater(rep.p99_dispatch_lag_sec, 9.0)

    def test_43_slo_empty_records_safe_defaults(self) -> None:
        rep = evaluate_job_slo([])
        self.assertEqual(rep.total_runs, 0)
        self.assertEqual(rep.success_rate, 1.0)
        self.assertEqual(rep.alert_state, "OK")

    def test_44_invalid_ttl_and_concurrent_lock_error(self) -> None:
        with self.assertRaises(ValueError):
            self.store.acquire_lease("job:bad", "w1", ttl_seconds=0.0, now_ts=100.0)
        self.store.acquire_lease("job:busy", "w1", ttl_seconds=120.0, now_ts=100.0)
        with self.assertRaises(RuntimeError):
            execute_idempotent_job(
                self.store,
                job_id="busy",
                owner_id="w2",
                scheduled_ts=100.0,
                now_ts=110.0,
                payload={"x": 1},
                handler=lambda p, t: p,
            )


if __name__ == "__main__":
    unittest.main()
