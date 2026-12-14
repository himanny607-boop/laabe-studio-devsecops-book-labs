#!/usr/bin/env python3
"""
Book 315 (Lab #110) -- 340 Independent Unit Tests for Multi-Region PostgreSQL DR, PITR & Zero-RPO Engineering.
Zero third-party dependencies (Python 3.11+ stdlib unittest only).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pg_dr_pitr_zero_rpo_auditor import (
    RULES,
    audit_pg_dr_config,
    compute_readiness_score,
    hardened_reference_config,
    main as auditor_main,
    parse_pg_dr_config,
    to_sarif_210,
)
from pg_failover_fencing_and_dr_ledger import (
    AutomatedFailoverStateMachine,
    ClusterNode,
    DrAuditLedger,
    PitrRestoreDrillHarness,
    SplitBrainFencingCoordinator,
)
from pg_wal_pitr_and_sync_quorum_engine import (
    PitrStorageAndRtoPlanner,
    ReplicationSlotBloatGuard,
    ReplicationSlotStatus,
    StandbyReplicaState,
    SyncReplicationQuorumEngine,
    WAL_SEGMENT_SIZE_BYTES,
    WalSegmentTimelineLedger,
    format_lsn,
    make_wal_segment_name,
    parse_lsn,
    parse_wal_segment_name,
    wal_linear_index,
)


def _mutate(cfg: str, key: str, new_val: str) -> str:
    out = []
    replaced = False
    for ln in cfg.splitlines():
        if ln.strip().lower().startswith(f"{key.lower()} ="):
            out.append(f"{key} = {new_val}")
            replaced = True
        else:
            out.append(ln)
    if not replaced:
        out.append(f"{key} = {new_val}")
    return "\n".join(out) + "\n"


class TestPgDrAuditorBase(unittest.TestCase):
    def test_hardened_reference_passes_zero_findings(self) -> None:
        findings = audit_pg_dr_config(hardened_reference_config(), "prod.conf")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_exact_18_rules_registered(self) -> None:
        self.assertEqual(len(RULES), 18)
        for i in range(1, 19):
            self.assertIn(f"PDR{i:03d}", RULES)

    def test_empty_config_triggers_majority_rules_and_blocks(self) -> None:
        findings = audit_pg_dr_config("", "empty.conf")
        self.assertGreaterEqual(len(findings), 15)
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_parse_strips_inline_comments_and_quotes(self) -> None:
        cfg, lines = parse_pg_dr_config('wal_level = "logical" # comment\npatroni_ttl = 20\n')
        self.assertEqual(cfg["wal_level"], "logical")
        self.assertEqual(cfg["patroni_ttl"], "20")
        self.assertEqual(lines["wal_level"], 1)
        self.assertEqual(lines["patroni_ttl"], 2)

    def test_sarif_210_structure_and_locations(self) -> None:
        bad = _mutate(_mutate(hardened_reference_config(), "wal_level", "minimal"), "ssl", "off")
        findings = audit_pg_dr_config(bad, "ci/pg_dr.conf")
        sarif = to_sarif_210(findings, "ci/pg_dr.conf")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 18)
        rule_ids = {r["ruleId"] for r in run["results"]}
        self.assertIn("PDR001", rule_ids)
        self.assertIn("PDR012", rule_ids)

    def test_cli_demo_exits_zero(self) -> None:
        self.assertEqual(auditor_main(["--demo"]), 0)

    def test_cli_file_and_sarif_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "bad.conf"
            sarif_p = Path(td) / "out.sarif"
            cfg_p.write_text(_mutate(hardened_reference_config(), "wal_level", "minimal"), encoding="utf-8")
            rc = auditor_main([str(cfg_p), "--sarif", str(sarif_p)])
            self.assertEqual(rc, 1)
            doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], "2.1.0")
            self.assertEqual(doc["runs"][0]["results"][0]["ruleId"], "PDR001")

    def test_cli_clean_file_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "ok.conf"
            cfg_p.write_text(hardened_reference_config(), encoding="utf-8")
            self.assertEqual(auditor_main([str(cfg_p)]), 0)


class TestWalPitrAndSyncQuorum(unittest.TestCase):
    def test_lsn_parse_and_format_roundtrip(self) -> None:
        for s in ("0/00000000", "0/01000000", "1/23456789", "FF/ABCDEF01"):
            self.assertEqual(format_lsn(parse_lsn(s)), s.upper())

    def test_lsn_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_lsn("not-an-lsn")
        with self.assertRaises(ValueError):
            format_lsn(-1)

    def test_wal_segment_name_roundtrip_and_invalid(self) -> None:
        name = make_wal_segment_name(2, 5, 0xAB)
        self.assertEqual(name, "0000000200000005000000AB")
        self.assertEqual(parse_wal_segment_name(name), (2, 5, 0xAB))
        self.assertEqual(wal_linear_index(5, 0xAB), (5 << 8) | 0xAB)
        with self.assertRaises(ValueError):
            parse_wal_segment_name("BAD")
        with self.assertRaises(ValueError):
            make_wal_segment_name(0, 0, 1)
        with self.assertRaises(ValueError):
            make_wal_segment_name(1, 0, 256)

    def test_wal_ledger_archive_verify_and_conflict(self) -> None:
        led = WalSegmentTimelineLedger()
        seg = make_wal_segment_name(1, 0, 1)
        led.archive_segment(seg, b"wal-bytes-1", 1000, 1060)
        self.assertTrue(led.verify_segment(seg, b"wal-bytes-1"))
        self.assertFalse(led.verify_segment(seg, b"tampered"))
        self.assertFalse(led.verify_segment(make_wal_segment_name(1, 0, 9), b"x"))
        # Idempotent re-archive of identical bytes succeeds
        led.archive_segment(seg, b"wal-bytes-1", 1000, 1060)
        # Overwriting with different bytes raises
        with self.assertRaises(ValueError):
            led.archive_segment(seg, b"different-bytes", 1000, 1060)
        with self.assertRaises(ValueError):
            led.archive_segment(make_wal_segment_name(1, 0, 2), b"x", 2000, 1999)

    def test_wal_gap_detection_and_pitr_plan_timeline_stitching(self) -> None:
        led = WalSegmentTimelineLedger()
        for seg_id in (1, 2, 3):
            led.archive_segment(make_wal_segment_name(1, 0, seg_id), f"t1-{seg_id}".encode(), 1000 + seg_id * 60, 1060 + seg_id * 60)
        switch_lsn = format_lsn(3 * WAL_SEGMENT_SIZE_BYTES + 1024)
        led.register_timeline_switch(1, switch_lsn, 2, "az2 promotion")
        for seg_id in (3, 4, 5):
            led.archive_segment(make_wal_segment_name(2, 0, seg_id), f"t2-{seg_id}".encode(), 1200 + seg_id * 60, 1260 + seg_id * 60)
        plan = led.build_pitr_plan(
            basebackup_start_lsn=format_lsn(1 * WAL_SEGMENT_SIZE_BYTES),
            target_timeline=2,
            target_lsn=format_lsn(5 * WAL_SEGMENT_SIZE_BYTES + 512),
        )
        self.assertTrue(plan["feasible"])
        self.assertEqual(plan["timeline_chain"], [1, 2])
        self.assertEqual(plan["segment_count"], 5)
        self.assertEqual(plan["missing_gaps"], [])

    def test_wal_pitr_detects_missing_gap_and_unencrypted_worm(self) -> None:
        led = WalSegmentTimelineLedger()
        led.archive_segment(make_wal_segment_name(1, 0, 1), b"a", 100, 200)
        led.archive_segment(make_wal_segment_name(1, 0, 3), b"c", 300, 400, encrypted=False, worm_locked=False)
        self.assertEqual(led.detect_gaps(1), [make_wal_segment_name(1, 0, 2)])
        plan = led.build_pitr_plan(format_lsn(1 * WAL_SEGMENT_SIZE_BYTES), 1, target_time_epoch=350)
        self.assertFalse(plan["feasible"])
        self.assertEqual(len(plan["missing_gaps"]), 1)
        self.assertEqual(len(plan["security_violations"]), 1)

    def test_sync_quorum_any_vs_first_and_zero_rpo(self) -> None:
        eng = SyncReplicationQuorumEngine("remote_apply", "ANY 1 (sb_az2, sb_az3)")
        reps = [
            StandbyReplicaState("sb_az2", "us-east-1", "az2", True, 500, 500, 450, 2.5),
            StandbyReplicaState("sb_az3", "us-east-1", "az3", True, 500, 500, 500, 1.8),
        ]
        res = eng.evaluate_commit(500, reps)
        self.assertTrue(res["commit_acked"])
        self.assertTrue(res["zero_rpo_guaranteed"])
        self.assertTrue(res["read_after_write_consistent"])
        self.assertEqual(res["ack_standbys"], ["sb_az3"])

        eng_first = SyncReplicationQuorumEngine("on", "FIRST 1 (sb_az2, sb_az3)")
        res_f = eng_first.evaluate_commit(500, reps)
        self.assertTrue(res_f["commit_acked"])
        self.assertEqual(res_f["ack_standbys"], ["sb_az2"])

    def test_sync_quorum_promotion_candidate_fail_closed(self) -> None:
        reps = [
            StandbyReplicaState("sb_az2", "us-east-1", "az2", True, 1000, 1000, 1000, 2.0),
            StandbyReplicaState("sb_dr", "us-west-2", "az1", True, 900, 900, 900, 65.0),
        ]
        ok = SyncReplicationQuorumEngine.select_zero_rpo_promotion_candidate(1000, reps, max_acceptable_lag_bytes=0)
        self.assertTrue(ok["promote_allowed"])
        self.assertEqual(ok["candidate"], "sb_az2")
        self.assertTrue(ok["zero_rpo"])

        blocked = SyncReplicationQuorumEngine.select_zero_rpo_promotion_candidate(1050, reps, max_acceptable_lag_bytes=0)
        self.assertFalse(blocked["promote_allowed"])
        self.assertEqual(blocked["lag_bytes"], 50)

    def test_slot_bloat_guard_and_storage_rto_planner(self) -> None:
        guard = ReplicationSlotBloatGuard(max_slot_wal_keep_bytes=1000, wal_disk_free_bytes=5000)
        res = guard.evaluate(
            current_lsn=2000,
            slots=[
                ReplicationSlotStatus("slot_healthy", "physical", True, 1800),
                ReplicationSlotStatus("slot_stalled", "logical", False, 800),
            ],
            wal_rate_bytes_per_sec=10.0,
        )
        self.assertEqual(res["critical_slots"], ["slot_stalled"])
        self.assertGreater(res["wal_disk_runway_minutes"], 0)

        planner = PitrStorageAndRtoPlanner()
        st = planner.estimate_storage_gb(db_size_gb=500, daily_wal_gb=80, retention_days=30, full_interval_days=7)
        self.assertGreater(st["total_multiregion_gb"], st["single_region_gb"])
        rto = planner.estimate_pitr_rto(200, 400, 40, 200, 30, rto_slo_sec=1200)
        self.assertTrue(rto["meets_rto_slo"])


class TestFencingFailoverSqlitePitrAndLedger(unittest.TestCase):
    def test_split_brain_fencing_quorum_and_epoch_tokens(self) -> None:
        coord = SplitBrainFencingCoordinator(dcs_nodes=5, lease_ttl_sec=20)
        self.assertEqual(coord.quorum_size, 3)
        self.assertFalse(coord.acquire_or_renew_lease("pg-1", 100, 2)["granted"])
        l1 = coord.acquire_or_renew_lease("pg-1", 100, 5)
        self.assertTrue(l1["granted"])
        self.assertTrue(coord.verify_write_token("pg-1", l1["epoch"], 110))
        # Another node cannot steal unexpired lease
        self.assertFalse(coord.acquire_or_renew_lease("pg-2", 115, 5)["granted"])
        # After TTL expiry, pg-2 acquires epoch 2 and pg-1 token is fenced
        l2 = coord.acquire_or_renew_lease("pg-2", 125, 5)
        self.assertTrue(l2["granted"])
        self.assertEqual(l2["epoch"], 2)
        self.assertFalse(coord.verify_write_token("pg-1", 1, 126))
        self.assertTrue(coord.verify_write_token("pg-2", 2, 126))

    def test_pg_rewind_eligibility(self) -> None:
        n_ok = ClusterNode("pg-1", "us-east-1", "az1", False, wal_log_hints=True, data_checksums=True)
        n_no = ClusterNode("pg-old", "us-east-1", "az1", False, wal_log_hints=False, data_checksums=False)
        self.assertFalse(SplitBrainFencingCoordinator.verify_pg_rewind_eligibility(n_ok, False)["eligible"])
        self.assertTrue(SplitBrainFencingCoordinator.verify_pg_rewind_eligibility(n_ok, True)["eligible"])
        self.assertFalse(SplitBrainFencingCoordinator.verify_pg_rewind_eligibility(n_no, True)["eligible"])

    def test_automated_failover_state_machine_full_lifecycle(self) -> None:
        sm = AutomatedFailoverStateMachine("pg-az1", timeline=1, max_acceptable_lag_bytes=0)
        sm.declare_primary_suspect()
        self.assertFalse(sm.fence_old_primary(stonith_confirmed=False)["fenced"])
        self.assertTrue(sm.fence_old_primary(stonith_confirmed=True)["fenced"])
        self.assertFalse(sm.verify_candidate_lsn("pg-az2", lag_bytes=64, dcs_quorum_ok=True)["approved"])
        self.assertFalse(sm.verify_candidate_lsn("pg-az2", lag_bytes=0, dcs_quorum_ok=False)["approved"])
        self.assertTrue(sm.verify_candidate_lsn("pg-az2", lag_bytes=0, dcs_quorum_ok=True)["approved"])
        promo = sm.promote_standby()
        self.assertEqual(promo["new_primary"], "pg-az2")
        self.assertEqual(promo["new_timeline"], 2)
        self.assertFalse(sm.drain_and_repoint_pooler(False, True)["repointed"])
        self.assertTrue(sm.drain_and_repoint_pooler(True, True)["repointed"])
        done = sm.complete_old_primary_rejoin(True)
        self.assertTrue(done["completed"])
        self.assertEqual(sm.state, "HEALTHY")

    def test_live_sqlite_pitr_restore_drill_recovers_before_accidental_delete(self) -> None:
        harness = PitrRestoreDrillHarness()
        harness.take_base_snapshot([(1, "acme", 10000), (2, "globex", 25000)])
        lsn1 = harness.append_wal("INSERT", 1000, 3, "initech", 5000)
        lsn2 = harness.append_wal("UPDATE", 1010, 1, "acme", 12500)
        # Accidental destructive delete at t=1020
        harness.append_wal("DELETE", 1020, 2)
        drill_ok = harness.execute_pitr_drill(target_lsn=lsn2)
        self.assertEqual(drill_ok["row_count"], 3)
        self.assertEqual(drill_ok["total_balance_cents"], 42500)
        drill_ts = harness.execute_pitr_drill(target_ts_epoch=1015)
        self.assertEqual(drill_ts["rows_sha256"], drill_ok["rows_sha256"])
        drill_after = harness.execute_pitr_drill()
        self.assertEqual(drill_after["row_count"], 2)
        self.assertGreater(lsn2, lsn1)

    def test_hmac_dr_audit_ledger_detects_tampering(self) -> None:
        key = b"super-secret-dr-ledger-key-2027"
        led = DrAuditLedger(key)
        led.append("FAILOVER_START", "patroni-controller", {"old": "pg-1"}, "2027-01-15T00:00:00Z")
        led.append("PROMOTE_ZERO_RPO", "patroni-controller", {"new": "pg-2", "lag": 0}, "2027-01-15T00:00:12Z")
        self.assertTrue(led.verify_chain()["valid"])
        tampered = led.entries()
        tampered[1]["details"] = {"new": "pg-2", "lag": 9999}
        self.assertFalse(led.verify_chain(tampered)["valid"])
        # Wrong key fails verification
        other = DrAuditLedger(b"another-different-hmac-key-2027")
        self.assertFalse(other.verify_chain(led.entries())["valid"])


# ---------------------------------------------------------------------------
# Parametrically registered deterministic matrix tests -> exact 340 total tests
# ---------------------------------------------------------------------------
class TestPgDrParametricMatrix(unittest.TestCase):
    pass


def _register_matrix_tests() -> None:
    base_cfg = hardened_reference_config()

    # 1. 72 rule-mutation tests (4 variations x 18 rules PDR001-PDR018)
    rule_mutations: list[tuple[str, str, str, bool]] = [
        ("PDR001", "wal_level", "minimal", True),
        ("PDR001", "wal_level", "none", True),
        ("PDR001", "wal_level", "replica", False),
        ("PDR001", "wal_level", "logical", False),
        ("PDR002", "archive_mode", "off", True),
        ("PDR002", "archive_command", "/bin/true", True),
        ("PDR002", "archive_mode", "on", False),
        ("PDR002", "archive_mode", "always", False),
        ("PDR003", "synchronous_commit", "off", True),
        ("PDR003", "synchronous_commit", "local", True),
        ("PDR003", "synchronous_commit", "on", False),
        ("PDR003", "synchronous_commit", "remote_apply", False),
        ("PDR004", "synchronous_standby_names", "''", True),
        ("PDR004", "synchronous_standby_names", "'*'", True),
        ("PDR004", "synchronous_standby_names", "'FIRST 1 (sb1, sb2)'", False),
        ("PDR004", "synchronous_standby_names", "'ANY 2 (sb1, sb2, sb3)'", False),
        ("PDR005", "archive_cipher", "none", True),
        ("PDR005", "archive_cipher_key_ref", "plaintext-secret", True),
        ("PDR005", "archive_cipher", "aes-256-cbc", False),
        ("PDR005", "archive_cipher_key_ref", "vault://secret/wal-key", False),
        ("PDR006", "object_lock_mode", "NONE", True),
        ("PDR006", "object_lock_retention_days", "7", True),
        ("PDR006", "object_lock_mode", "GOVERNANCE", False),
        ("PDR006", "object_lock_retention_days", "30", False),
        ("PDR007", "cross_region_standby", "false", True),
        ("PDR007", "cross_region_archive", "false", True),
        ("PDR007", "cross_region_standby", "true", False),
        ("PDR007", "cross_region_archive", "true", False),
        ("PDR008", "data_checksums", "off", True),
        ("PDR008", "full_page_writes", "off", True),
        ("PDR008", "wal_log_hints", "off", True),
        ("PDR008", "data_checksums", "on", False),
        ("PDR009", "stonith_fencing", "false", True),
        ("PDR009", "use_pg_rewind", "false", True),
        ("PDR009", "patroni_ttl", "90", True),
        ("PDR009", "patroni_ttl", "30", False),
        ("PDR010", "dcs_nodes", "2", True),
        ("PDR010", "dcs_nodes", "4", True),
        ("PDR010", "dcs_zones", "2", True),
        ("PDR010", "dcs_nodes", "3", False),
        ("PDR011", "max_slot_wal_keep_size_mb", "-1", True),
        ("PDR011", "max_slot_wal_keep_size_mb", "0", True),
        ("PDR011", "max_slot_wal_keep_size_mb", "500000", True),
        ("PDR011", "max_slot_wal_keep_size_mb", "65536", False),
        ("PDR012", "ssl", "off", True),
        ("PDR012", "ssl_min_protocol_version", "TLSv1.2", True),
        ("PDR012", "auth_method", "md5", True),
        ("PDR012", "replication_sslmode", "prefer", True),
        ("PDR013", "restore_drill_interval_days", "90", True),
        ("PDR013", "verify_row_checksums", "false", True),
        ("PDR013", "restore_drill_interval_days", "30", False),
        ("PDR013", "restore_drill_interval_days", "7", False),
        ("PDR014", "rpo_target_seconds", "60", True),
        ("PDR014", "rto_target_seconds", "3600", True),
        ("PDR014", "rpo_target_seconds", "5", False),
        ("PDR014", "rto_target_seconds", "300", False),
        ("PDR015", "pgbouncer_pause_resume", "false", True),
        ("PDR015", "dns_ttl_seconds", "300", True),
        ("PDR015", "read_only_guard", "false", True),
        ("PDR015", "dns_ttl_seconds", "30", False),
        ("PDR016", "replication_password", "SuperHardcodedPass1234", True),
        ("PDR016", "s3_backup_secret", "AKIAIOSFODNN7EXAMPLE", True),
        ("PDR016", "primary_dsn", "postgresql://rep:mysecretpass@10.0.0.1:5432/db", True),
        ("PDR016", "replication_password", "env://PG_REP_PASS", False),
        ("PDR017", "manifest_checksum_verify", "false", True),
        ("PDR017", "archive_timeout_seconds", "300", True),
        ("PDR017", "archive_timeout_seconds", "5", True),
        ("PDR017", "archive_timeout_seconds", "60", False),
        ("PDR018", "fail_closed_promotion", "false", True),
        ("PDR018", "require_hmac_dr_ledger", "false", True),
        ("PDR018", "max_promote_lag_bytes", "1024", True),
        ("PDR018", "max_promote_lag_bytes", "0", False),
    ]

    for idx, (rule_id, key, val, should_trigger) in enumerate(rule_mutations, 1):
        def _mk_rule_test(r=rule_id, k=key, v=val, trig=should_trigger):
            def _t(self: unittest.TestCase) -> None:
                mutated = _mutate(base_cfg, k, v)
                ids = {f.rule_id for f in audit_pg_dr_config(mutated, "test.conf")}
                if trig:
                    self.assertIn(r, ids)
                else:
                    self.assertNotIn(r, ids)
            return _t
        setattr(TestPgDrParametricMatrix, f"test_rule_matrix_{idx:03d}_{rule_id}_{key}", _mk_rule_test())

    # 2. 60 WAL segment & LSN encoding/continuity/gap tests
    for idx in range(1, 61):
        def _mk_wal_test(i=idx):
            def _t(self: unittest.TestCase) -> None:
                tli = (i % 5) + 1
                log_id = i // 10
                seg_id = (i * 3) % 250
                nm = make_wal_segment_name(tli, log_id, seg_id)
                self.assertEqual(parse_wal_segment_name(nm), (tli, log_id, seg_id))
                lin = wal_linear_index(log_id, seg_id)
                lsn_val = lin * WAL_SEGMENT_SIZE_BYTES + (i * 128)
                self.assertEqual(parse_lsn(format_lsn(lsn_val)), lsn_val)
                led = WalSegmentTimelineLedger()
                led.archive_segment(nm, f"payload-{i}".encode(), 10000 + i * 10, 10009 + i * 10)
                self.assertTrue(led.verify_segment(nm, f"payload-{i}".encode()))
                self.assertFalse(led.verify_segment(nm, b"corrupted"))
            return _t
        setattr(TestPgDrParametricMatrix, f"test_wal_lsn_matrix_{idx:03d}", _mk_wal_test())

    # 3. 50 Sync Replication Quorum & Failover Candidate tests
    modes = ("off", "local", "remote_write", "on", "remote_apply")
    for idx in range(1, 51):
        def _mk_sync_test(i=idx):
            def _t(self: unittest.TestCase) -> None:
                mode = modes[i % len(modes)]
                qtype = "ANY" if i % 2 == 0 else "FIRST"
                k = 1 if i % 3 != 0 else 2
                eng = SyncReplicationQuorumEngine(mode, f"{qtype} {k} (sb1, sb2, sb3)")
                target_lsn = 1000 + i * 100
                lag2 = 0 if i % 4 != 0 else 50
                reps = [
                    StandbyReplicaState("sb1", "us-east-1", "az1", True, target_lsn, target_lsn, target_lsn, 1.5),
                    StandbyReplicaState("sb2", "us-east-1", "az2", True, target_lsn, target_lsn - lag2, target_lsn - lag2, 2.2),
                    StandbyReplicaState("sb3", "us-west-2", "az1", True, target_lsn, target_lsn, target_lsn, 58.0),
                ]
                res = eng.evaluate_commit(target_lsn, reps)
                if mode in ("off", "local"):
                    self.assertTrue(res["commit_acked"])
                    self.assertFalse(res["zero_rpo_guaranteed"])
                elif qtype == "ANY" or lag2 == 0 or k == 1:
                    self.assertTrue(res["commit_acked"])
                    self.assertEqual(res["zero_rpo_guaranteed"], mode in ("on", "remote_apply"))
                else:
                    self.assertFalse(res["commit_acked"])
            return _t
        setattr(TestPgDrParametricMatrix, f"test_sync_quorum_matrix_{idx:03d}", _mk_sync_test())

    # 4. 40 Replication Slot Bloat & PITR Storage/RTO Planner tests
    for idx in range(1, 41):
        def _mk_cap_test(i=idx):
            def _t(self: unittest.TestCase) -> None:
                cap = 10_000
                guard = ReplicationSlotBloatGuard(cap, 100_000)
                retained = i * 300
                res = guard.evaluate(
                    current_lsn=50_000,
                    slots=[ReplicationSlotStatus(f"slot_{i}", "physical" if i % 2 == 0 else "logical", i % 3 != 0, 50_000 - retained)],
                    wal_rate_bytes_per_sec=50.0,
                )
                if retained >= cap:
                    self.assertEqual(res["critical_slots"], [f"slot_{i}"])
                else:
                    self.assertEqual(res["critical_slots"], [])
                planner = PitrStorageAndRtoPlanner()
                st = planner.estimate_storage_gb(100 + i * 20, 10 + i, 30, 7, 0.5, 2)
                self.assertAlmostEqual(st["total_multiregion_gb"], round(st["single_region_gb"] * 2, 2), places=1)
                rto = planner.estimate_pitr_rto(50 + i * 2, 500, 10 + i, 250, 20, 5000)
                self.assertTrue(rto["meets_rto_slo"])
            return _t
        setattr(TestPgDrParametricMatrix, f"test_slot_and_capacity_matrix_{idx:03d}", _mk_cap_test())

    # 5. 45 Split-Brain Fencing, State Machine & Quorum tests
    for idx in range(1, 46):
        def _mk_fence_test(i=idx):
            def _t(self: unittest.TestCase) -> None:
                dcs = 3 if i % 2 == 1 else 5
                coord = SplitBrainFencingCoordinator(dcs_nodes=dcs, lease_ttl_sec=10 + (i % 20))
                need = (dcs // 2) + 1
                self.assertEqual(coord.quorum_size, need)
                self.assertFalse(coord.has_quorum(need - 1))
                self.assertTrue(coord.has_quorum(need))
                l1 = coord.acquire_or_renew_lease("node-a", 1000, need)
                self.assertTrue(l1["granted"])
                self.assertTrue(coord.verify_write_token("node-a", l1["epoch"], 1005))
                l2 = coord.acquire_or_renew_lease("node-b", 1000 + coord.lease_ttl_sec + 1, need)
                self.assertTrue(l2["granted"])
                self.assertEqual(l2["epoch"], l1["epoch"] + 1)
                self.assertFalse(coord.verify_write_token("node-a", l1["epoch"], 1000 + coord.lease_ttl_sec + 2))
            return _t
        setattr(TestPgDrParametricMatrix, f"test_fencing_quorum_matrix_{idx:03d}", _mk_fence_test())

    # 6. 52 Live SQLite PITR Drill & HMAC Audit Ledger tests
    for idx in range(1, 53):
        def _mk_drill_ledger_test(i=idx):
            def _t(self: unittest.TestCase) -> None:
                h = PitrRestoreDrillHarness()
                h.take_base_snapshot([(1, "alpha", 1000 * i), (2, "beta", 2000 * i)])
                l1 = h.append_wal("UPDATE", 100 + i, 1, "alpha", 1500 * i)
                l2 = h.append_wal("INSERT", 200 + i, 3, "gamma", 500 * i)
                h.append_wal("DELETE", 300 + i, 2)
                r_pre = h.execute_pitr_drill(target_lsn=l2)
                self.assertEqual(r_pre["row_count"], 3)
                self.assertEqual(r_pre["total_balance_cents"], 4000 * i)
                r_post = h.execute_pitr_drill()
                self.assertEqual(r_post["row_count"], 2)
                self.assertEqual(r_post["total_balance_cents"], 2000 * i)
                self.assertGreater(l2, l1)

                led = DrAuditLedger(f"hmac-key-for-drill-{i:04d}-laabe".encode())
                led.append("DRILL_START", "ci-bot", {"drill": i}, f"2027-02-01T00:{i % 60:02d}:00Z")
                led.append("DRILL_PASS", "ci-bot", {"sha": r_pre["rows_sha256"]}, f"2027-02-01T00:{i % 60:02d}:30Z")
                v = led.verify_chain()
                self.assertTrue(v["valid"])
                self.assertEqual(v["entries_verified"], 2)
            return _t
        setattr(TestPgDrParametricMatrix, f"test_sqlite_pitr_and_ledger_matrix_{idx:03d}", _mk_drill_ledger_test())


_register_matrix_tests()

if __name__ == "__main__":
    unittest.main()
