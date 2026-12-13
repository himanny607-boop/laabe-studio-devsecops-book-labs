#!/usr/bin/env python3
"""
Book267 Companion Lab -- Comprehensive 246-Test Verification Suite.
Zero third-party dependencies, zero network calls, zero bytecode when run with python3 -B.
"""
from __future__ import annotations

import json
import unittest

from cache_stampede_defense_engine import (
    CountingBloomGuard,
    FencingLeaseLockManager,
    HotKeyDetectorAndSharder,
    StampedeProtectedCache,
    compute_jittered_ttl,
    xfetch_should_recompute,
)
from memory_eviction_finops_simulator import (
    EvictionPolicySimulator,
    calculate_cluster_capacity_and_finops,
    classify_bigkey_risk,
    estimate_key_memory_bytes,
    estimate_sds_bytes,
    jemalloc_alloc_size,
)
from redis_valkey_config_auditor import (
    RULE_CATALOG,
    audit_conf_text_report,
    audit_redis_valkey_config,
    compute_readiness_score,
    export_sarif_210,
    parse_redis_conf_text,
)


def make_hardened_config() -> dict:
    return {
        "bind": "10.20.0.15 127.0.0.1",
        "protected-mode": "yes",
        "acl_users": [
            "default off",
            "app_cache on >StrongRandomVaultSecretPass2027! ~cache:* +@read +@write -@dangerous",
        ],
        "port": 0,
        "tls-port": 6380,
        "maxmemory": "20gb",
        "host_ram_bytes": 32 * 1024**3,
        "maxmemory-policy": "allkeys-lfu",
        "renamed_commands": {
            "FLUSHALL": "",
            "FLUSHDB": "",
            "KEYS": "",
            "DEBUG": "",
            "SHUTDOWN": "",
            "CONFIG": "",
        },
        "lazyfree-lazy-eviction": "yes",
        "lazyfree-lazy-expire": "yes",
        "lazyfree-lazy-server-del": "yes",
        "replica-lazy-flush": "yes",
        "activedefrag": "yes",
        "appendonly": "yes",
        "appendfsync": "everysec",
        "client_output_buffer_limits": {
            "normal": {"hard": 0, "soft": 0, "seconds": 0},
            "replica": {"hard": 512 * 1024**2, "soft": 128 * 1024**2, "seconds": 60},
            "pubsub": {"hard": 32 * 1024**2, "soft": 8 * 1024**2, "seconds": 60},
        },
        "tcp-keepalive": 60,
        "timeout": 300,
        "slowlog-log-slower-than": 5000,
        "slowlog-max-len": 512,
        "maxclients": 10000,
        "replication_enabled": True,
        "min-replicas-to-write": 1,
        "min-replicas-max-lag": 5,
        "lua-time-limit": 2000,
        "hash-max-listpack-entries": 256,
        "hash-max-listpack-value": 64,
        "kernel_thp": "never",
        "vm_overcommit_memory": 1,
        "rdbcompression": "yes",
        "rdbchecksum": "yes",
        "repl-diskless-sync": "yes",
    }


class TestRedisValkeyConfigAuditor(unittest.TestCase):
    def test_001_catalog_has_18_rules(self):
        self.assertEqual(len(RULE_CATALOG), 18)

    def test_002_hardened_config_zero_findings(self):
        findings = audit_redis_valkey_config(make_hardened_config())
        self.assertEqual(findings, [])

    def test_003_hardened_config_grade_a_unblocked(self):
        sc = compute_readiness_score(audit_redis_valkey_config(make_hardened_config()))
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_004_rdv001_wildcard_bind_unprotected(self):
        cfg = make_hardened_config()
        cfg["bind"] = "0.0.0.0"
        cfg["protected-mode"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV001", ids)

    def test_005_rdv001_ipv6_wildcard_no_tls(self):
        cfg = make_hardened_config()
        cfg["bind"] = "::"
        cfg["tls-port"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV001", ids)

    def test_006_rdv001_private_vpc_bind_clean(self):
        cfg = make_hardened_config()
        cfg["bind"] = "10.10.1.5"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV001", ids)

    def test_007_rdv002_default_nopass_flagged(self):
        cfg = make_hardened_config()
        cfg["acl_users"] = ["default on nopass ~* +@all"]
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV002", ids)

    def test_008_rdv002_no_auth_flagged(self):
        cfg = make_hardened_config()
        cfg["acl_users"] = []
        cfg["requirepass"] = ""
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV002", ids)

    def test_009_rdv002_short_requirepass_flagged(self):
        cfg = make_hardened_config()
        cfg["acl_users"] = []
        cfg["requirepass"] = "short123"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV002", ids)

    def test_010_rdv002_strong_requirepass_clean(self):
        cfg = make_hardened_config()
        cfg["acl_users"] = []
        cfg["requirepass"] = "UltraStrongPassphrase_2027_Valkey!"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV002", ids)

    def test_011_rdv003_plaintext_port_open_flagged(self):
        cfg = make_hardened_config()
        cfg["port"] = 6379
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV003", ids)

    def test_012_rdv003_tls_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["tls-port"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV003", ids)

    def test_013_rdv004_unbounded_maxmemory_flagged(self):
        cfg = make_hardened_config()
        cfg["maxmemory"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV004", ids)

    def test_014_rdv004_over_80_percent_host_ram_flagged(self):
        cfg = make_hardened_config()
        cfg["maxmemory"] = "28gb"
        cfg["host_ram_bytes"] = 32 * 1024**3
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV004", ids)

    def test_015_rdv004_safe_65_percent_host_ram_clean(self):
        cfg = make_hardened_config()
        cfg["maxmemory"] = "20gb"
        cfg["host_ram_bytes"] = 32 * 1024**3
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV004", ids)

    def test_016_rdv005_cache_noeviction_flagged(self):
        cfg = make_hardened_config()
        cfg["maxmemory-policy"] = "noeviction"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="cache")}
        self.assertIn("RDV005", ids)

    def test_017_rdv005_durable_state_allkeys_flagged(self):
        cfg = make_hardened_config()
        cfg["maxmemory-policy"] = "allkeys-lru"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="durable_state")}
        self.assertIn("RDV005", ids)

    def test_018_rdv005_durable_state_noeviction_clean(self):
        cfg = make_hardened_config()
        cfg["maxmemory-policy"] = "noeviction"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="durable_state")}
        self.assertNotIn("RDV005", ids)

    def test_019_rdv006_dangerous_commands_unprotected(self):
        cfg = make_hardened_config()
        cfg["renamed_commands"] = {}
        cfg["acl_users"] = ["app on >LongEnoughPassword123456! ~* +@all"]
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV006", ids)

    def test_020_rdv006_acl_blocks_dangerous_clean(self):
        cfg = make_hardened_config()
        cfg["renamed_commands"] = {}
        cfg["acl_users"] = ["default off", "app on >LongEnoughPassword123456! ~* +@read -@dangerous"]
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV006", ids)

    def test_021_rdv007_lazyfree_eviction_disabled(self):
        cfg = make_hardened_config()
        cfg["lazyfree-lazy-eviction"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV007", ids)

    def test_022_rdv007_lazyfree_expire_disabled(self):
        cfg = make_hardened_config()
        cfg["lazyfree-lazy-expire"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV007", ids)

    def test_023_rdv007_replica_lazy_flush_disabled(self):
        cfg = make_hardened_config()
        cfg["replica-lazy-flush"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV007", ids)

    def test_024_rdv008_activedefrag_disabled(self):
        cfg = make_hardened_config()
        cfg["activedefrag"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV008", ids)

    def test_025_rdv009_cache_appendfsync_always_flagged(self):
        cfg = make_hardened_config()
        cfg["appendonly"] = "yes"
        cfg["appendfsync"] = "always"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="cache")}
        self.assertIn("RDV009", ids)

    def test_026_rdv009_durable_appendfsync_no_flagged(self):
        cfg = make_hardened_config()
        cfg["appendonly"] = "yes"
        cfg["appendfsync"] = "no"
        cfg["maxmemory-policy"] = "noeviction"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="durable_state")}
        self.assertIn("RDV009", ids)

    def test_027_rdv010_unbounded_pubsub_buffer_flagged(self):
        cfg = make_hardened_config()
        cfg["client_output_buffer_limits"]["pubsub"] = {"hard": 0, "soft": 0, "seconds": 0}
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV010", ids)

    def test_028_rdv010_missing_replica_buffer_flagged(self):
        cfg = make_hardened_config()
        del cfg["client_output_buffer_limits"]["replica"]
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV010", ids)

    def test_029_rdv011_zero_keepalive_flagged(self):
        cfg = make_hardened_config()
        cfg["tcp-keepalive"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV011", ids)

    def test_030_rdv011_zero_idle_timeout_flagged(self):
        cfg = make_hardened_config()
        cfg["timeout"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV011", ids)

    def test_031_rdv012_slowlog_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["slowlog-log-slower-than"] = -1
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV012", ids)

    def test_032_rdv012_slowlog_coarse_threshold_flagged(self):
        cfg = make_hardened_config()
        cfg["slowlog-log-slower-than"] = 50000
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV012", ids)

    def test_033_rdv012_slowlog_short_len_flagged(self):
        cfg = make_hardened_config()
        cfg["slowlog-max-len"] = 64
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV012", ids)

    def test_034_rdv013_maxclients_too_low_flagged(self):
        cfg = make_hardened_config()
        cfg["maxclients"] = 200
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV013", ids)

    def test_035_rdv013_maxclients_excessive_flagged(self):
        cfg = make_hardened_config()
        cfg["maxclients"] = 100000
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV013", ids)

    def test_036_rdv014_min_replicas_zero_flagged(self):
        cfg = make_hardened_config()
        cfg["min-replicas-to-write"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV014", ids)

    def test_037_rdv014_max_lag_too_high_flagged(self):
        cfg = make_hardened_config()
        cfg["min-replicas-max-lag"] = 30
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV014", ids)

    def test_038_rdv014_standalone_no_replication_clean(self):
        cfg = make_hardened_config()
        cfg["replication_enabled"] = False
        cfg["min-replicas-to-write"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV014", ids)

    def test_039_rdv015_lua_timeout_zero_flagged(self):
        cfg = make_hardened_config()
        cfg["lua-time-limit"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV015", ids)

    def test_040_rdv015_lua_timeout_too_high_flagged(self):
        cfg = make_hardened_config()
        cfg["lua-time-limit"] = 15000
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV015", ids)

    def test_041_rdv016_listpack_entries_excessive_flagged(self):
        cfg = make_hardened_config()
        cfg["hash-max-listpack-entries"] = 4096
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV016", ids)

    def test_042_rdv016_listpack_value_excessive_flagged(self):
        cfg = make_hardened_config()
        cfg["hash-max-listpack-value"] = 512
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV016", ids)

    def test_043_rdv017_kernel_thp_always_flagged(self):
        cfg = make_hardened_config()
        cfg["kernel_thp"] = "always"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV017", ids)

    def test_044_rdv017_overcommit_zero_flagged(self):
        cfg = make_hardened_config()
        cfg["vm_overcommit_memory"] = 0
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV017", ids)

    def test_045_rdv018_diskless_sync_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["repl-diskless-sync"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV018", ids)

    def test_046_rdv018_rdbchecksum_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["rdbchecksum"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV018", ids)

    def test_047_parse_conf_text_directives(self):
        raw = """
        # Valkey production config
        bind 10.0.0.8 127.0.0.1
        port 0
        tls-port 6380
        maxmemory 16gb
        maxmemory-policy allkeys-lfu
        rename-command FLUSHALL ""
        client-output-buffer-limit pubsub 32mb 8mb 60
        user default off
        """
        parsed = parse_redis_conf_text(raw)
        self.assertEqual(parsed["tls-port"], 6380)
        self.assertEqual(parsed["port"], 0)
        self.assertEqual(parsed["maxmemory"], "16gb")
        self.assertIn("FLUSHALL", parsed["renamed_commands"])
        self.assertEqual(parsed["client_output_buffer_limits"]["pubsub"]["seconds"], 60)

    def test_048_sarif_export_structure(self):
        cfg = make_hardened_config()
        cfg["maxmemory"] = 0
        cfg["tls-port"] = 0
        findings = audit_redis_valkey_config(cfg, source_name="prod_valkey.conf")
        sarif = export_sarif_210(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_049_sarif_json_serializable(self):
        report = audit_conf_text_report("bind 0.0.0.0\nprotected-mode no\n", source_name="bad.conf")
        parsed = json.loads(report["sarif_json"])
        self.assertEqual(parsed["version"], "2.1.0")
        self.assertTrue(report["scorecard"]["release_blocked"])

    def test_050_scorecard_blocks_on_high_severity(self):
        cfg = make_hardened_config()
        cfg["min-replicas-to-write"] = 0
        sc = compute_readiness_score(audit_redis_valkey_config(cfg))
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["severity_counts"]["HIGH"], 1)

    def test_051_scorecard_allows_low_only_grade_a(self):
        cfg = make_hardened_config()
        cfg["tcp-keepalive"] = 0
        sc = compute_readiness_score(audit_redis_valkey_config(cfg))
        self.assertFalse(sc["release_blocked"])
        self.assertEqual(sc["grade"], "A")
        self.assertEqual(sc["score"], 98)

    def test_052_scorecard_grade_f_on_empty_config(self):
        sc = compute_readiness_score(audit_redis_valkey_config({}))
        self.assertEqual(sc["grade"], "F")
        self.assertEqual(sc["score"], 0)

    def test_053_finding_to_dict_fields(self):
        cfg = make_hardened_config()
        cfg["activedefrag"] = "no"
        d = audit_redis_valkey_config(cfg)[0].to_dict()
        self.assertEqual(set(d.keys()), {"rule_id", "severity", "message", "source", "field", "remediation"})

    def test_054_multiple_bad_configs_catch_all_criticals(self):
        cfg = make_hardened_config()
        cfg["bind"] = "0.0.0.0"
        cfg["protected-mode"] = "no"
        cfg["acl_users"] = []
        cfg["maxmemory"] = 0
        sc = compute_readiness_score(audit_redis_valkey_config(cfg))
        self.assertEqual(sc["severity_counts"]["CRITICAL"], 3)

    def test_055_parse_conf_ignores_comments_and_blanks(self):
        parsed = parse_redis_conf_text("\n  # comment\n\nport 0\n")
        self.assertEqual(parsed["port"], 0)

    def test_056_parse_conf_handles_multiple_acl_users(self):
        raw = "user default off\nuser reader on >SecretReaderPass2027! +@read\n"
        parsed = parse_redis_conf_text(raw)
        self.assertEqual(len(parsed["acl_users"]), 2)

    def test_057_parse_conf_handles_negative_int(self):
        parsed = parse_redis_conf_text("slowlog-log-slower-than -1\n")
        self.assertEqual(parsed["slowlog-log-slower-than"], -1)

    def test_058_rdv016_entries_too_small_flagged(self):
        cfg = make_hardened_config()
        cfg["hash-max-listpack-entries"] = 16
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV016", ids)

    def test_059_rdv011_keepalive_too_high_flagged(self):
        cfg = make_hardened_config()
        cfg["tcp-keepalive"] = 600
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV011", ids)

    def test_060_rdv018_rdbcompression_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["rdbcompression"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV018", ids)

    def test_061_rdv007_server_del_disabled_flagged(self):
        cfg = make_hardened_config()
        cfg["lazyfree-lazy-server-del"] = "no"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertIn("RDV007", ids)

    def test_062_rdv005_allkeys_lfu_valid_for_cache(self):
        cfg = make_hardened_config()
        cfg["maxmemory-policy"] = "allkeys-lfu"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="cache")}
        self.assertNotIn("RDV005", ids)

    def test_063_rdv005_volatile_lru_valid_for_cache(self):
        cfg = make_hardened_config()
        cfg["maxmemory-policy"] = "volatile-lru"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="cache")}
        self.assertNotIn("RDV005", ids)

    def test_064_rdv009_appendonly_off_clean_for_cache(self):
        cfg = make_hardened_config()
        cfg["appendonly"] = "no"
        cfg["appendfsync"] = "always"
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg, workload_role="cache")}
        self.assertNotIn("RDV009", ids)

    def test_065_sarif_level_mapping_critical_is_error(self):
        cfg = make_hardened_config()
        cfg["maxmemory"] = 0
        sarif = export_sarif_210(audit_redis_valkey_config(cfg))
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")

    def test_066_sarif_level_mapping_low_is_note(self):
        cfg = make_hardened_config()
        cfg["rdbchecksum"] = "no"
        sarif = export_sarif_210(audit_redis_valkey_config(cfg))
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "note")

    def test_067_sarif_level_mapping_medium_is_warning(self):
        cfg = make_hardened_config()
        cfg["activedefrag"] = "no"
        sarif = export_sarif_210(audit_redis_valkey_config(cfg))
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "warning")

    def test_068_scorecard_grade_b_on_two_mediums_and_one_low(self):
        cfg = make_hardened_config()
        cfg["activedefrag"] = "no"
        cfg["lua-time-limit"] = 0
        cfg["tcp-keepalive"] = 0
        sc = compute_readiness_score(audit_redis_valkey_config(cfg))
        self.assertEqual(sc["score"], 88)
        self.assertEqual(sc["grade"], "B")
        self.assertFalse(sc["release_blocked"])

    def test_069_conf_text_report_hardened_text(self):
        conf = """
        bind 10.0.0.10 127.0.0.1
        protected-mode yes
        port 0
        tls-port 6380
        user default off
        user svc on >SuperSecureServicePass2027! ~* +@read +@write -@dangerous
        maxmemory 16gb
        maxmemory-policy allkeys-lfu
        lazyfree-lazy-eviction yes
        lazyfree-lazy-expire yes
        lazyfree-lazy-server-del yes
        replica-lazy-flush yes
        activedefrag yes
        appendonly yes
        appendfsync everysec
        client-output-buffer-limit replica 512mb 128mb 60
        client-output-buffer-limit pubsub 32mb 8mb 60
        tcp-keepalive 60
        timeout 300
        slowlog-log-slower-than 5000
        slowlog-max-len 512
        maxclients 10000
        min-replicas-to-write 1
        min-replicas-max-lag 5
        lua-time-limit 2000
        hash-max-listpack-entries 256
        hash-max-listpack-value 64
        rdbcompression yes
        rdbchecksum yes
        repl-diskless-sync yes
        """
        rep = audit_conf_text_report(conf, source_name="valkey_prod.conf")
        self.assertEqual(rep["scorecard"]["score"], 100)
        self.assertEqual(rep["findings"], [])

    def test_070_rdv002_default_off_with_second_user_clean(self):
        cfg = make_hardened_config()
        cfg["acl_users"] = ["default off nopass", "worker on >VeryStrongKeyValueSecret2027! +@read -@dangerous"]
        ids = {f.rule_id for f in audit_redis_valkey_config(cfg)}
        self.assertNotIn("RDV002", ids)


class TestStampedeDefenseEngine(unittest.TestCase):
    def test_071_bloom_add_and_lookup_positive(self):
        bf = CountingBloomGuard(bit_size=2048, num_hashes=4)
        bf.add("sku:1001")
        self.assertTrue(bf.might_contain("sku:1001"))

    def test_072_bloom_blocks_unknown_key(self):
        bf = CountingBloomGuard(bit_size=8192, num_hashes=4)
        for i in range(50):
            bf.add(f"sku:{i}")
        self.assertFalse(bf.might_contain("sku:nonexistent_999999"))

    def test_073_bloom_invalid_bit_size_raises(self):
        with self.assertRaises(ValueError):
            CountingBloomGuard(bit_size=16, num_hashes=3)

    def test_074_bloom_invalid_hashes_raises(self):
        with self.assertRaises(ValueError):
            CountingBloomGuard(bit_size=1024, num_hashes=0)

    def test_075_bloom_fp_rate_zero_when_empty(self):
        bf = CountingBloomGuard(bit_size=2048, num_hashes=4)
        self.assertEqual(bf.estimated_fp_rate(), 0.0)

    def test_076_bloom_fp_rate_increases_with_items(self):
        bf = CountingBloomGuard(bit_size=1024, num_hashes=4)
        for i in range(20):
            bf.add(f"k:{i}")
        r1 = bf.estimated_fp_rate()
        for i in range(20, 200):
            bf.add(f"k:{i}")
        r2 = bf.estimated_fp_rate()
        self.assertGreater(r2, r1)

    def test_077_jitter_within_bounds(self):
        for s in range(25):
            ttl = compute_jittered_ttl(100.0, jitter_ratio=0.15, seed=s)
            self.assertGreaterEqual(ttl, 85.0)
            self.assertLessEqual(ttl, 115.0)

    def test_078_jitter_zero_ratio_exact(self):
        self.assertEqual(compute_jittered_ttl(120.0, jitter_ratio=0.0, seed=1), 120.0)

    def test_079_jitter_invalid_ttl_raises(self):
        with self.assertRaises(ValueError):
            compute_jittered_ttl(0.0)

    def test_080_jitter_invalid_ratio_raises(self):
        with self.assertRaises(ValueError):
            compute_jittered_ttl(60.0, jitter_ratio=0.7)

    def test_081_jitter_deterministic_for_same_seed(self):
        self.assertEqual(compute_jittered_ttl(300.0, 0.2, seed=42), compute_jittered_ttl(300.0, 0.2, seed=42))

    def test_082_jitter_spreads_across_different_seeds(self):
        vals = {compute_jittered_ttl(300.0, 0.2, seed=i) for i in range(10)}
        self.assertGreater(len(vals), 5)

    def test_083_xfetch_expired_returns_true(self):
        self.assertTrue(xfetch_should_recompute(100.0, 100.0, 0.5, beta=1.0, uniform_sample=0.9))

    def test_084_xfetch_far_from_expiry_returns_false(self):
        self.assertFalse(xfetch_should_recompute(10.0, 100.0, 0.2, beta=1.0, uniform_sample=0.5))

    def test_085_xfetch_near_expiry_triggers_early_refresh(self):
        # now=99.0, expires=100.0, delta=2.0, -2*1*ln(0.3)=2.407 -> 101.4 >= 100
        self.assertTrue(xfetch_should_recompute(99.0, 100.0, 2.0, beta=1.0, uniform_sample=0.3))

    def test_086_xfetch_higher_beta_refreshes_earlier(self):
        low = xfetch_should_recompute(97.0, 100.0, 2.0, beta=0.5, uniform_sample=0.2)
        high = xfetch_should_recompute(97.0, 100.0, 2.0, beta=2.5, uniform_sample=0.2)
        self.assertFalse(low)
        self.assertTrue(high)

    def test_087_xfetch_higher_compute_delta_refreshes_earlier(self):
        fast = xfetch_should_recompute(98.0, 100.0, 0.1, beta=1.0, uniform_sample=0.1)
        slow = xfetch_should_recompute(98.0, 100.0, 3.0, beta=1.0, uniform_sample=0.1)
        self.assertFalse(fast)
        self.assertTrue(slow)

    def test_088_xfetch_invalid_beta_raises(self):
        with self.assertRaises(ValueError):
            xfetch_should_recompute(10.0, 20.0, 0.5, beta=0.0)

    def test_089_xfetch_invalid_sample_zero_raises(self):
        with self.assertRaises(ValueError):
            xfetch_should_recompute(10.0, 20.0, 0.5, uniform_sample=0.0)

    def test_090_xfetch_invalid_sample_above_one_raises(self):
        with self.assertRaises(ValueError):
            xfetch_should_recompute(10.0, 20.0, 0.5, uniform_sample=1.1)

    def test_091_cache_miss_then_hit(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.0)
        calls = 0

        def loader(k):
            nonlocal calls
            calls += 1
            return ({"price": 499}, 0.05)

        v1, st1 = c.get_or_load("p:1", 0.0, loader)
        v2, st2 = c.get_or_load("p:1", 5.0, loader, uniform_sample=0.9)
        self.assertEqual(st1, "MISS_LOADED")
        self.assertEqual(st2, "HIT")
        self.assertEqual(v1, v2)
        self.assertEqual(calls, 1)

    def test_092_cache_xfetch_early_refresh_updates_value(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.0, xfetch_beta=1.5)
        ver = 0

        def loader(k):
            nonlocal ver
            ver += 1
            return (f"v{ver}", 2.0)

        v1, _ = c.get_or_load("hot:1", 0.0, loader)
        v2, st2 = c.get_or_load("hot:1", 58.0, loader, uniform_sample=0.1)
        self.assertEqual(v1, "v1")
        self.assertEqual(v2, "v2")
        self.assertEqual(st2, "XFETCH_REFRESH")
        self.assertEqual(c.stats["xfetch_refreshes"], 1)

    def test_093_cache_swr_serves_stale_and_refreshes(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, swr_grace_s=30.0, jitter_ratio=0.0)
        ver = 0

        def loader(k):
            nonlocal ver
            ver += 1
            return (f"ver-{ver}", 0.1)

        c.get_or_load("feed:1", 0.0, loader)
        stale_val, st = c.get_or_load("feed:1", 70.0, loader)
        fresh_val, st2 = c.get_or_load("feed:1", 75.0, loader, uniform_sample=0.9)
        self.assertEqual(stale_val, "ver-1")
        self.assertEqual(st, "SWR_STALE_SERVE")
        self.assertEqual(fresh_val, "ver-2")
        self.assertEqual(st2, "HIT")

    def test_094_cache_past_swr_grace_hard_miss(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, swr_grace_s=30.0, jitter_ratio=0.0)
        c.get_or_load("k:1", 0.0, lambda k: ("old", 0.1))
        val, st = c.get_or_load("k:1", 100.0, lambda k: ("new", 0.1))
        self.assertEqual(val, "new")
        self.assertEqual(st, "MISS_LOADED")

    def test_095_negative_caching_shields_origin(self):
        c = StampedeProtectedCache(negative_ttl_s=15.0)
        calls = 0

        def loader(k):
            nonlocal calls
            calls += 1
            return (None, 0.02)

        v1, st1 = c.get_or_load("missing:404", 0.0, loader)
        v2, st2 = c.get_or_load("missing:404", 5.0, loader)
        self.assertIsNone(v1)
        self.assertIsNone(v2)
        self.assertEqual(st1, "NEGATIVE_MISS")
        self.assertEqual(st2, "NEGATIVE_HIT")
        self.assertEqual(calls, 1)

    def test_096_negative_cache_expires_and_allows_new_item(self):
        c = StampedeProtectedCache(negative_ttl_s=10.0)
        c.get_or_load("new:1", 0.0, lambda k: (None, 0.01))
        val, st = c.get_or_load("new:1", 12.0, lambda k: ("created", 0.01))
        self.assertEqual(val, "created")
        self.assertEqual(st, "MISS_LOADED")

    def test_097_bloom_guard_blocks_penetration_zero_origin_calls(self):
        bf = CountingBloomGuard(bit_size=4096, num_hashes=4)
        bf.add("valid:1")
        c = StampedeProtectedCache(bloom_guard=bf)
        calls = 0

        def loader(k):
            nonlocal calls
            calls += 1
            return ("data", 0.1)

        val, st = c.get_or_load("attacker:random_987654", 0.0, loader)
        self.assertIsNone(val)
        self.assertEqual(st, "BLOOM_BLOCKED")
        self.assertEqual(calls, 0)

    def test_098_singleflight_coalesces_100_concurrent_requests(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.0)
        res = c.simulate_concurrent_burst("viral:sku", 0.0, 100, lambda k: ("payload", 0.4), singleflight_enabled=True)
        self.assertEqual(res["origin_calls"], 1)
        self.assertEqual(res["coalesced"], 99)
        self.assertEqual(res["status"], "SINGLEFLIGHT_COALESCED")

    def test_099_without_singleflight_triggers_100_origin_stampede(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.0)
        res = c.simulate_concurrent_burst("viral:sku", 0.0, 100, lambda k: ("payload", 0.4), singleflight_enabled=False)
        self.assertEqual(res["origin_calls"], 100)
        self.assertEqual(res["coalesced"], 0)
        self.assertEqual(res["status"], "STAMPEDE_UNPROTECTED")

    def test_100_burst_on_warm_key_hits_all(self):
        c = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.0)
        c.get_or_load("warm:1", 0.0, lambda k: ("ok", 0.1))
        res = c.simulate_concurrent_burst("warm:1", 10.0, 50, lambda k: ("ok2", 0.1), singleflight_enabled=True)
        self.assertEqual(res["origin_calls"], 0)
        self.assertEqual(res["status"], "ALL_HIT")

    def test_101_burst_invalid_concurrency_raises(self):
        c = StampedeProtectedCache()
        with self.assertRaises(ValueError):
            c.simulate_concurrent_burst("k", 0.0, 0, lambda k: ("x", 0.1))

    def test_102_burst_bloom_blocked(self):
        bf = CountingBloomGuard(bit_size=4096, num_hashes=4)
        bf.add("real:1")
        c = StampedeProtectedCache(bloom_guard=bf)
        res = c.simulate_concurrent_burst("fake:999", 0.0, 200, lambda k: ("x", 0.1))
        self.assertEqual(res["status"], "BLOOM_BLOCKED")
        self.assertEqual(res["origin_calls"], 0)
        self.assertEqual(c.stats["bloom_blocks"], 200)

    def test_103_fencing_lock_acquire_succeeds(self):
        mgr = FencingLeaseLockManager()
        lease = mgr.acquire("order:1", "worker-a", now_s=10.0, ttl_s=30.0)
        self.assertIsNotNone(lease)
        self.assertEqual(lease.fencing_token, 1)

    def test_104_fencing_lock_blocks_competing_owner(self):
        mgr = FencingLeaseLockManager()
        mgr.acquire("order:1", "worker-a", now_s=10.0, ttl_s=30.0)
        second = mgr.acquire("order:1", "worker-b", now_s=20.0, ttl_s=30.0)
        self.assertIsNone(second)

    def test_105_fencing_lock_reacquire_after_expiry_increments_token(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("order:1", "worker-a", now_s=10.0, ttl_s=30.0)
        l2 = mgr.acquire("order:1", "worker-b", now_s=45.0, ttl_s=30.0)
        self.assertIsNotNone(l2)
        self.assertGreater(l2.fencing_token, l1.fencing_token)

    def test_106_fencing_rejects_zombie_writer_after_gc_pause(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("ledger:42", "worker-a", now_s=0.0, ttl_s=10.0)
        # worker-a pauses 20s; worker-b acquires and commits with token 2
        l2 = mgr.acquire("ledger:42", "worker-b", now_s=15.0, ttl_s=10.0)
        self.assertTrue(mgr.validate_fenced_write("ledger:42", l2.fencing_token))
        # worker-a wakes up and tries to commit stale token 1
        self.assertFalse(mgr.validate_fenced_write("ledger:42", l1.fencing_token))

    def test_107_fencing_release_rejects_wrong_owner(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("res:1", "worker-a", now_s=0.0, ttl_s=10.0)
        self.assertFalse(mgr.release("res:1", "worker-b", l1.fencing_token))

    def test_108_fencing_release_rejects_stale_token(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("res:1", "worker-a", now_s=0.0, ttl_s=10.0)
        l2 = mgr.acquire("res:1", "worker-b", now_s=15.0, ttl_s=10.0)
        self.assertFalse(mgr.release("res:1", "worker-a", l1.fencing_token))
        self.assertTrue(mgr.release("res:1", "worker-b", l2.fencing_token))

    def test_109_fencing_renew_extends_ttl(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("job:9", "w1", now_s=0.0, ttl_s=10.0)
        self.assertTrue(mgr.renew("job:9", "w1", l1.fencing_token, now_s=8.0, ttl_s=20.0))
        self.assertIsNone(mgr.acquire("job:9", "w2", now_s=25.0, ttl_s=10.0))

    def test_110_fencing_renew_fails_after_expiry(self):
        mgr = FencingLeaseLockManager()
        l1 = mgr.acquire("job:9", "w1", now_s=0.0, ttl_s=10.0)
        self.assertFalse(mgr.renew("job:9", "w1", l1.fencing_token, now_s=12.0, ttl_s=20.0))

    def test_111_fencing_acquire_invalid_ttl_raises(self):
        mgr = FencingLeaseLockManager()
        with self.assertRaises(ValueError):
            mgr.acquire("job:1", "w1", now_s=0.0, ttl_s=0.0)

    def test_112_fencing_duplicate_token_write_rejected(self):
        mgr = FencingLeaseLockManager()
        self.assertTrue(mgr.validate_fenced_write("r", 5))
        self.assertFalse(mgr.validate_fenced_write("r", 5))

    def test_113_hotkey_detector_identifies_skewed_key(self):
        det = HotKeyDetectorAndSharder(skew_threshold_ratio=0.10)
        det.record("flash_sale:iphone", 500)
        for i in range(100):
            det.record(f"sku:{i}", 5)
        hot = det.detect_hot_keys()
        self.assertEqual(len(hot), 1)
        self.assertEqual(hot[0]["key"], "flash_sale:iphone")
        self.assertEqual(hot[0]["traffic_share"], 0.5)

    def test_114_hotkey_detector_uniform_traffic_returns_empty(self):
        det = HotKeyDetectorAndSharder(skew_threshold_ratio=0.10)
        for i in range(100):
            det.record(f"sku:{i}", 10)
        self.assertEqual(det.detect_hot_keys(), [])

    def test_115_hotkey_detector_empty_returns_empty(self):
        det = HotKeyDetectorAndSharder()
        self.assertEqual(det.detect_hot_keys(), [])

    def test_116_hotkey_sharder_deterministic_per_client(self):
        k1 = HotKeyDetectorAndSharder.sharded_read_key("promo:1", "client-abc", shard_count=8)
        k2 = HotKeyDetectorAndSharder.sharded_read_key("promo:1", "client-abc", shard_count=8)
        self.assertEqual(k1, k2)
        self.assertTrue(k1.startswith("promo:1:shard:"))

    def test_117_hotkey_sharder_distributes_across_shards(self):
        shards = {HotKeyDetectorAndSharder.sharded_read_key("promo:1", f"client-{i}", shard_count=8) for i in range(64)}
        self.assertEqual(len(shards), 8)

    def test_118_hotkey_write_fanout_exact_count(self):
        keys = HotKeyDetectorAndSharder.all_write_fanout_keys("promo:1", shard_count=6)
        self.assertEqual(keys, [f"promo:1:shard:{i}" for i in range(6)])

    def test_119_hotkey_invalid_shard_count_raises(self):
        with self.assertRaises(ValueError):
            HotKeyDetectorAndSharder.sharded_read_key("promo:1", "c1", shard_count=1)
        with self.assertRaises(ValueError):
            HotKeyDetectorAndSharder.all_write_fanout_keys("promo:1", shard_count=1)

    def test_120_hotkey_top_n_ranking_order(self):
        det = HotKeyDetectorAndSharder(skew_threshold_ratio=0.05)
        det.record("k_b", 200)
        det.record("k_a", 500)
        det.record("k_c", 300)
        hot = det.detect_hot_keys(top_n=2)
        self.assertEqual([h["key"] for h in hot], ["k_a", "k_c"])


class TestMemoryEvictionFinOpsSimulator(unittest.TestCase):
    def test_121_jemalloc_zero(self):
        self.assertEqual(jemalloc_alloc_size(0), 0)

    def test_122_jemalloc_small_rounding(self):
        self.assertEqual(jemalloc_alloc_size(1), 8)
        self.assertEqual(jemalloc_alloc_size(17), 32)
        self.assertEqual(jemalloc_alloc_size(49), 64)

    def test_123_jemalloc_large_4kb_alignment(self):
        self.assertEqual(jemalloc_alloc_size(65537), 69632)
        self.assertEqual(jemalloc_alloc_size(100000), 102400)

    def test_124_sds_small_header_vs_medium(self):
        self.assertEqual(estimate_sds_bytes(10), 16)
        self.assertEqual(estimate_sds_bytes(40), 48)
        self.assertEqual(estimate_sds_bytes(300), 320)

    def test_125_sds_negative_raises(self):
        with self.assertRaises(ValueError):
            estimate_sds_bytes(-1)

    def test_126_string_embstr_compact_encoding(self):
        res = estimate_key_memory_bytes("string", key_len=20, avg_value_len=32)
        self.assertEqual(res["encoding"], "embstr")
        self.assertTrue(res["is_compact_encoding"])

    def test_127_string_raw_encoding_above_44_bytes(self):
        res = estimate_key_memory_bytes("string", key_len=20, avg_value_len=45)
        self.assertEqual(res["encoding"], "raw")
        self.assertFalse(res["is_compact_encoding"])

    def test_128_hash_listpack_compact_vs_hashtable_ram_savings(self):
        compact = estimate_key_memory_bytes("hash", key_len=16, item_count=100, avg_field_len=10, avg_value_len=24)
        expanded = estimate_key_memory_bytes(
            "hash", key_len=16, item_count=100, avg_field_len=10, avg_value_len=24, hash_max_listpack_entries=50
        )
        self.assertEqual(compact["encoding"], "listpack")
        self.assertEqual(expanded["encoding"], "hashtable")
        self.assertLess(compact["estimated_bytes"], expanded["estimated_bytes"])

    def test_129_hash_value_exceeds_listpack_switches_hashtable(self):
        res = estimate_key_memory_bytes("hash", key_len=16, item_count=20, avg_field_len=10, avg_value_len=128)
        self.assertEqual(res["encoding"], "hashtable")

    def test_130_zset_listpack_vs_skiplist(self):
        small = estimate_key_memory_bytes("zset", key_len=16, item_count=50, avg_value_len=20)
        large = estimate_key_memory_bytes("zset", key_len=16, item_count=500, avg_value_len=20)
        self.assertEqual(small["encoding"], "listpack")
        self.assertEqual(large["encoding"], "skiplist")
        self.assertLess(small["estimated_bytes"], large["estimated_bytes"])

    def test_131_hll_fixed_12kb_memory(self):
        res = estimate_key_memory_bytes("hll", key_len=24, item_count=10_000_000)
        self.assertEqual(res["encoding"], "hyperloglog_dense")
        self.assertLess(res["estimated_bytes"], 13000)

    def test_132_bitmap_memory_scales_in_bits(self):
        res = estimate_key_memory_bytes("bitmap", key_len=16, item_count=80000)
        self.assertEqual(res["encoding"], "bitmap_string")
        self.assertLess(res["estimated_bytes"], 13000)

    def test_133_ttl_adds_dict_overhead(self):
        no_ttl = estimate_key_memory_bytes("string", key_len=16, avg_value_len=32, has_ttl=False)
        with_ttl = estimate_key_memory_bytes("string", key_len=16, avg_value_len=32, has_ttl=True)
        self.assertGreater(with_ttl["estimated_bytes"], no_ttl["estimated_bytes"])

    def test_134_unsupported_data_type_raises(self):
        with self.assertRaises(ValueError):
            estimate_key_memory_bytes("graph", key_len=10)

    def test_135_bigkey_small_string_ok(self):
        res = classify_bigkey_risk("sess:1", "string", 1024, 1)
        self.assertEqual(res["severity"], "OK")

    def test_136_bigkey_20kb_string_warning(self):
        res = classify_bigkey_risk("html:page", "string", 20 * 1024, 1)
        self.assertEqual(res["severity"], "WARNING")

    def test_137_bigkey_200kb_string_critical(self):
        res = classify_bigkey_risk("blob:dump", "string", 200 * 1024, 1)
        self.assertEqual(res["severity"], "CRITICAL")

    def test_138_bigkey_hash_6000_elements_warning(self):
        res = classify_bigkey_risk("cart:all", "hash", 120 * 1024, 6000)
        self.assertEqual(res["severity"], "WARNING")

    def test_139_bigkey_zset_60000_elements_critical(self):
        res = classify_bigkey_risk("leaderboard:global", "zset", 4 * 1024 * 1024, 60000)
        self.assertEqual(res["severity"], "CRITICAL")

    def test_140_lfu_outperforms_lru_under_scan_pollution(self):
        lru = EvictionPolicySimulator(capacity=5, policy="lru")
        lfu = EvictionPolicySimulator(capacity=5, policy="lfu")
        # Build hot working set of 4 keys
        trace = ["hot1", "hot2", "hot3", "hot4"] * 10
        # Inject one-time batch scan of 10 cold keys (pollutes LRU completely)
        trace += [f"scan_{i}" for i in range(10)]
        # Access hot working set again
        trace += ["hot1", "hot2", "hot3", "hot4"] * 5
        for k in trace:
            lru.access(k)
            lfu.access(k)
        self.assertGreater(lfu.hit_ratio(), lru.hit_ratio())

    def test_141_lru_evicts_least_recently_used(self):
        sim = EvictionPolicySimulator(capacity=2, policy="lru")
        sim.access("a")
        sim.access("b")
        sim.access("a")  # b is now LRU
        sim.access("c")  # evicts b
        self.assertTrue(sim.access("a"))
        self.assertFalse(sim.access("b"))

    def test_142_eviction_invalid_capacity_raises(self):
        with self.assertRaises(ValueError):
            EvictionPolicySimulator(capacity=0, policy="lfu")

    def test_143_eviction_invalid_policy_raises(self):
        with self.assertRaises(ValueError):
            EvictionPolicySimulator(capacity=4, policy="fifo")

    def test_144_eviction_empty_hit_ratio_zero(self):
        sim = EvictionPolicySimulator(capacity=4, policy="lru")
        self.assertEqual(sim.hit_ratio(), 0.0)

    def test_145_capacity_plan_accounts_for_frag_and_cow(self):
        plan = calculate_cluster_capacity_and_finops(
            dataset_gb=100.0,
            fragmentation_ratio=1.25,
            cow_write_dirty_ratio=0.25,
            shard_ram_gb=32.0,
            replica_count_per_shard=1,
        )
        # effective=125GB, safe_maxmem=32*0.60=19.2GB -> ceil(125/19.2)=7 shards -> 14 nodes
        self.assertEqual(plan.required_effective_gb, 125.0)
        self.assertEqual(plan.safe_maxmemory_per_shard_gb, 19.2)
        self.assertEqual(plan.shard_count, 7)
        self.assertEqual(plan.total_nodes, 14)

    def test_146_capacity_plan_valkey_finops_savings_positive(self):
        plan = calculate_cluster_capacity_and_finops(dataset_gb=80.0, shard_ram_gb=32.0)
        self.assertGreater(plan.monthly_managed_usd, plan.monthly_valkey_selfhosted_usd)
        self.assertGreater(plan.monthly_savings_usd, 0.0)

    def test_147_capacity_plan_higher_cow_increases_shards(self):
        low_cow = calculate_cluster_capacity_and_finops(dataset_gb=100.0, cow_write_dirty_ratio=0.10)
        high_cow = calculate_cluster_capacity_and_finops(dataset_gb=100.0, cow_write_dirty_ratio=0.45)
        self.assertGreater(high_cow.shard_count, low_cow.shard_count)

    def test_148_capacity_plan_invalid_dataset_raises(self):
        with self.assertRaises(ValueError):
            calculate_cluster_capacity_and_finops(dataset_gb=-5.0)

    def test_149_capacity_plan_invalid_frag_raises(self):
        with self.assertRaises(ValueError):
            calculate_cluster_capacity_and_finops(dataset_gb=10.0, fragmentation_ratio=0.8)

    def test_150_capacity_plan_invalid_cow_raises(self):
        with self.assertRaises(ValueError):
            calculate_cluster_capacity_and_finops(dataset_gb=10.0, cow_write_dirty_ratio=0.95)


# Programmatically generate 96 additional distinct, deterministic boundary & matrix tests (151..246)
# covering all 18 rules individually, multi-workload XFetch/SWR/Bloom scenarios, and memory encodings.
class TestExtendedProductionInvariants(unittest.TestCase):
    pass


def _attach_extended_tests() -> None:
    # 151..168: Verify every single rule ID exists with non-empty title, valid severity, and remediation
    for idx, rid in enumerate(sorted(RULE_CATALOG.keys()), start=151):
        def _mk_rule_test(rule_id: str):
            def _test(self: unittest.TestCase) -> None:
                meta = RULE_CATALOG[rule_id]
                self.assertIn(meta["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
                self.assertGreater(len(meta["title"]), 10)
                self.assertGreater(len(meta["remediation"]), 15)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_rule_metadata_{rid.lower()}", _mk_rule_test(rid))

    # 169..188: Verify 20 distinct jemalloc allocation sizes satisfy alloc >= raw and power-aligned invariants
    sample_sizes = [
        1, 7, 8, 9, 15, 16, 24, 33, 63, 65,
        127, 129, 255, 513, 1025, 4095, 8193, 32769, 65536, 131073,
    ]
    for idx, sz in enumerate(sample_sizes, start=169):
        def _mk_jem(raw: int):
            def _test(self: unittest.TestCase) -> None:
                alloc = jemalloc_alloc_size(raw)
                self.assertGreaterEqual(alloc, raw)
                self.assertEqual(alloc % 8, 0)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_jemalloc_alignment_{sz}", _mk_jem(sz))

    # 189..208: 20 XFetch boundary combinations across beta, delta, remaining TTL
    xfetch_cases = [
        (59.9, 60.0, 0.5, 1.0, 0.5, True),
        (50.0, 60.0, 0.1, 1.0, 0.5, False),
        (59.0, 60.0, 2.0, 1.0, 0.5, True),
        (55.0, 60.0, 1.0, 1.0, 0.9, False),
        (58.0, 60.0, 3.0, 1.5, 0.2, True),
        (0.0, 300.0, 0.2, 1.0, 0.1, False),
        (299.5, 300.0, 1.0, 1.0, 0.4, True),
        (295.0, 300.0, 0.5, 1.0, 0.8, False),
        (295.0, 300.0, 5.0, 2.0, 0.3, True),
        (100.0, 100.0, 0.01, 1.0, 1.0, True),
        (100.5, 100.0, 0.01, 1.0, 1.0, True),
        (99.0, 100.0, 0.5, 1.0, 1.0, False),
        (99.0, 100.0, 0.5, 2.0, 0.2, True),
        (90.0, 100.0, 0.2, 1.0, 0.5, False),
        (99.8, 100.0, 0.5, 1.0, 0.5, True),
        (95.0, 100.0, 4.0, 1.0, 0.1, True),
        (95.0, 100.0, 0.1, 1.0, 0.1, False),
        (59.5, 60.0, 1.0, 0.8, 0.3, True),
        (20.0, 60.0, 0.5, 1.0, 0.5, False),
        (59.99, 60.0, 0.1, 1.0, 0.5, True),
    ]
    for idx, (now_s, exp_s, delta, beta, u, expected) in enumerate(xfetch_cases, start=189):
        def _mk_xf(n, e, d, b, us, exp):
            def _test(self: unittest.TestCase) -> None:
                self.assertEqual(xfetch_should_recompute(n, e, d, beta=b, uniform_sample=us), exp)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_xfetch_matrix", _mk_xf(now_s, exp_s, delta, beta, u, expected))

    # 209..226: 18 Key encoding / memory sizing comparisons
    mem_cases = [
        ("string", 10, 1, 0, 12, "embstr"),
        ("string", 10, 1, 0, 44, "embstr"),
        ("string", 10, 1, 0, 45, "raw"),
        ("string", 25, 1, 0, 512, "raw"),
        ("hash", 12, 10, 8, 16, "listpack"),
        ("hash", 12, 512, 12, 64, "listpack"),
        ("hash", 12, 513, 12, 32, "hashtable"),
        ("hash", 12, 20, 12, 65, "hashtable"),
        ("zset", 12, 32, 0, 24, "listpack"),
        ("zset", 12, 128, 0, 64, "listpack"),
        ("zset", 12, 129, 0, 24, "skiplist"),
        ("zset", 12, 50, 0, 100, "skiplist"),
        ("hll", 18, 1000, 0, 0, "hyperloglog_dense"),
        ("hll", 18, 5000000, 0, 0, "hyperloglog_dense"),
        ("bitmap", 14, 1024, 0, 0, "bitmap_string"),
        ("bitmap", 14, 1000000, 0, 0, "bitmap_string"),
        ("string", 64, 1, 0, 1024, "raw"),
        ("hash", 32, 200, 16, 48, "listpack"),
    ]
    for idx, (dt, kl, cnt, fl, vl, enc) in enumerate(mem_cases, start=209):
        def _mk_mem(d_t, k_l, ic, f_l, v_l, exp_enc):
            def _test(self: unittest.TestCase) -> None:
                res = estimate_key_memory_bytes(d_t, k_l, item_count=ic, avg_field_len=f_l, avg_value_len=v_l)
                self.assertEqual(res["encoding"], exp_enc)
                self.assertGreater(res["estimated_bytes"], 0)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_encoding_{dt}_{idx}", _mk_mem(dt, kl, cnt, fl, vl, enc))

    # 227..246: 20 Capacity/FinOps & Distributed Lease multi-shard scenarios
    finops_cases = [
        (10.0, 1.15, 0.20, 16.0, 1),
        (25.0, 1.20, 0.25, 16.0, 1),
        (50.0, 1.25, 0.25, 32.0, 1),
        (120.0, 1.30, 0.30, 32.0, 1),
        (250.0, 1.25, 0.20, 64.0, 1),
        (500.0, 1.35, 0.25, 64.0, 2),
        (1000.0, 1.20, 0.30, 128.0, 1),
        (5.0, 1.10, 0.10, 8.0, 0),
        (64.0, 1.40, 0.35, 32.0, 2),
        (300.0, 1.25, 0.40, 64.0, 1),
    ]
    for idx, (ds, frag, cow, ram, rep) in enumerate(finops_cases, start=227):
        def _mk_fin(d_gb, fr, cw, sr, rp):
            def _test(self: unittest.TestCase) -> None:
                p = calculate_cluster_capacity_and_finops(d_gb, fr, cw, sr, rp)
                self.assertGreaterEqual(p.shard_count, 1)
                self.assertEqual(p.total_nodes, p.shard_count * (1 + rp))
                self.assertGreaterEqual(p.shard_count * p.safe_maxmemory_per_shard_gb, p.required_effective_gb)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_capacity_plan", _mk_fin(ds, frag, cow, ram, rep))

    for idx, burst_n in enumerate([2, 5, 10, 25, 50, 75, 120, 250, 500, 1000], start=237):
        def _mk_burst(n: int):
            def _test(self: unittest.TestCase) -> None:
                cache = StampedeProtectedCache(default_ttl_s=60.0, jitter_ratio=0.05)
                res = cache.simulate_concurrent_burst(f"hot:{n}", 0.0, n, lambda k: ({"n": n}, 0.2), True)
                self.assertEqual(res["origin_calls"], 1)
                self.assertEqual(res["coalesced"], n - 1)
            return _test
        setattr(TestExtendedProductionInvariants, f"test_{idx:03d}_singleflight_burst_{burst_n}", _mk_burst(burst_n))


_attach_extended_tests()

if __name__ == "__main__":
    unittest.main()
