#!/usr/bin/env python3
"""Book190 190th Edition Zero-Dependency Unit Test Suite (178 Tests).

Tests every single rule across:
  - Pillar 1: Apache Kafka (KFK-001..KFK-025)
  - Pillar 2: Redis/Valkey (RDV-001..RDV-025)
  - Pillar 3: ISO/IEC 27001:2022 Annex A (ISO-001..ISO-025)
  - Cross-Pillar Compound Attack Chains (KRI-X01..KRI-X05)
  - Parsers, OASIS SARIF 2.1.0, PR Markdown, CLI exit codes, and edge cases.
"""
from __future__ import annotations

import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from iso27001_annexa_auditor import (
    ANNEX_A_2022_TOTAL,
    ISO27001_RULES,
    audit_iso27001_posture,
    build_hardened_iso27001_baseline,
    build_vulnerable_iso27001_sample,
)
from kafka_security_auditor import (
    KAFKA_RULES,
    audit_kafka_posture,
    build_hardened_kafka_baseline,
    build_vulnerable_kafka_sample,
    parse_server_properties,
)
from redis_valkey_auditor import (
    REDIS_VALKEY_RULES,
    audit_redis_valkey_posture,
    build_hardened_redis_valkey_baseline,
    build_vulnerable_redis_valkey_sample,
    parse_redis_conf,
)
from unified_190th_gate_cli import (
    COMPOUND_CHAINS,
    build_hardened_unified_bundle,
    build_vulnerable_unified_bundle,
    correlate_compound_chains,
    emit_sarif_210,
    evaluate_unified_bundle,
    main as cli_main,
    render_pr_markdown,
)


def _rule_ids(res: dict) -> set[str]:
    return {f["rule_id"] for f in res["findings"]}


class TestKafkaSecurityAuditor(unittest.TestCase):
    def setUp(self):
        self.base = build_hardened_kafka_baseline()

    def test_kafka_catalog_has_25_rules(self):
        self.assertEqual(len(KAFKA_RULES), 25)

    def test_kafka_hardened_baseline_scores_100(self):
        res = audit_kafka_posture(self.base)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["rules_evaluated"], 25)

    def test_kafka_vulnerable_sample_triggers_all_25_rules(self):
        res = audit_kafka_posture(build_vulnerable_kafka_sample())
        self.assertEqual(res["score"], 0)
        self.assertEqual(_rule_ids(res), set(KAFKA_RULES.keys()))

    def test_parse_server_properties_basic(self):
        props = parse_server_properties("# comment\nlisteners = SASL_SSL://:9093\nssl.protocol=TLSv1.3\n\ninvalid_line\n")
        self.assertEqual(props["listeners"], "SASL_SSL://:9093")
        self.assertEqual(props["ssl.protocol"], "TLSv1.3")
        self.assertNotIn("invalid_line", props)

    def test_parse_server_properties_equals_in_value(self):
        props = parse_server_properties("sasl.jaas.config=Module required username=foo password=bar;")
        self.assertIn("username=foo", props["sasl.jaas.config"])

    def test_kfk_001_plaintext_listener(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["listeners"] = "PLAINTEXT://0.0.0.0:9092"
        self.assertIn("KFK-001", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_001_plaintext_map(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["listener.security.protocol.map"] = "INTERNAL:PLAINTEXT,CONTROLLER:SASL_SSL"
        self.assertIn("KFK-001", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_002_weak_tls_protocol(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["ssl.enabled.protocols"] = "TLSv1.2,TLSv1.3"
        self.assertIn("KFK-002", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_002_wrong_ssl_protocol_header(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["ssl.protocol"] = "TLSv1.2"
        self.assertIn("KFK-002", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_003_client_auth_requested_not_required(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["ssl.client.auth"] = "requested"
        self.assertIn("KFK-003", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_004_plain_sasl(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["sasl.enabled.mechanisms"] = "PLAIN"
        self.assertIn("KFK-004", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_004_empty_sasl(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["sasl.enabled.mechanisms"] = ""
        self.assertIn("KFK-004", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_005_inter_broker_plaintext(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["security.inter.broker.protocol"] = "PLAINTEXT"
        self.assertIn("KFK-005", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_006_missing_authorizer(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["authorizer.class.name"] = ""
        self.assertIn("KFK-006", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_006_acl_authorizer_accepted(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["authorizer.class.name"] = "kafka.security.authorizer.AclAuthorizer"
        self.assertNotIn("KFK-006", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_007_fail_open_acl(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["allow.everyone.if.no.acl.found"] = "true"
        self.assertIn("KFK-007", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_008_wildcard_principal(self):
        p = copy.deepcopy(self.base)
        p["acls"].append({"principal": "User:*", "resource_type": "TOPIC", "resource_name": "a", "operation": "READ"})
        self.assertIn("KFK-008", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_008_wildcard_topic(self):
        p = copy.deepcopy(self.base)
        p["acls"].append({"principal": "User:svc", "resource_type": "TOPIC", "resource_name": "*", "operation": "READ"})
        self.assertIn("KFK-008", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_008_operation_all(self):
        p = copy.deepcopy(self.base)
        p["acls"].append({"principal": "User:svc", "resource_type": "TOPIC", "resource_name": "orders", "operation": "ALL"})
        self.assertIn("KFK-008", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_009_auto_create_topics(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["auto.create.topics.enable"] = "true"
        self.assertIn("KFK-009", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_010_unclean_leader_election(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["unclean.leader.election.enable"] = "true"
        self.assertIn("KFK-010", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_011_low_min_isr(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["min.insync.replicas"] = "1"
        self.assertIn("KFK-011", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_011_low_replication_factor(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["default.replication.factor"] = "2"
        self.assertIn("KFK-011", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_012_kraft_controller_insecure(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["listener.security.protocol.map"] = "SASL_SSL:SASL_SSL,CONTROLLER:PLAINTEXT"
        self.assertIn("KFK-012", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_013_legacy_zk_without_tls(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["zookeeper.connect"] = "zk01:2181"
        p["broker_properties"]["zookeeper.ssl.client.enable"] = "false"
        self.assertIn("KFK-013", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_013_legacy_zk_with_tls_and_acl_passes(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["zookeeper.connect"] = "zk01:2182"
        p["broker_properties"]["zookeeper.ssl.client.enable"] = "true"
        p["broker_properties"]["zookeeper.set.acl"] = "true"
        self.assertNotIn("KFK-013", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_014_hardcoded_keystore_password(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["ssl.keystore.password"] = "raw_password"
        self.assertIn("KFK-014", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_014_hardcoded_jaas_password(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["sasl.jaas.config"] = "ScramLoginModule required username='u' password='p';"
        self.assertIn("KFK-014", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_015_missing_hostname_verification(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["ssl.endpoint.identification.algorithm"] = ""
        self.assertIn("KFK-015", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_016_unbounded_default_retention(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["log.retention.ms"] = "-1"
        self.assertIn("KFK-016", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_016_pii_topic_retention_exceeds_7d(self):
        p = copy.deepcopy(self.base)
        p["topics"][0]["retention_ms"] = 14 * 86400 * 1000
        self.assertIn("KFK-016", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_017_http_schema_registry(self):
        p = copy.deepcopy(self.base)
        p["schema_registry"]["url"] = "http://sr.internal:8081"
        self.assertIn("KFK-017", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_017_unauth_schema_registry(self):
        p = copy.deepcopy(self.base)
        p["schema_registry"]["authentication_method"] = "NONE"
        self.assertIn("KFK-017", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_018_connect_override_all(self):
        p = copy.deepcopy(self.base)
        p["kafka_connect"]["connector_client_config_override_policy"] = "All"
        self.assertIn("KFK-018", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_018_connect_no_tls(self):
        p = copy.deepcopy(self.base)
        p["kafka_connect"]["rest_tls_enabled"] = False
        self.assertIn("KFK-018", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_019_missing_audit_logging(self):
        p = copy.deepcopy(self.base)
        p["audit_logging"]["authorizer_audit_enabled"] = False
        self.assertIn("KFK-019", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_019_missing_worm_sink(self):
        p = copy.deepcopy(self.base)
        p["audit_logging"]["worm_sink_enabled"] = False
        self.assertIn("KFK-019", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_020_wildcard_super_user(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["super.users"] = "User:*"
        self.assertIn("KFK-020", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_020_too_many_super_users(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["super.users"] = "User:a;User:b;User:c;User:d"
        self.assertIn("KFK-020", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_021_unencrypted_volume(self):
        p = copy.deepcopy(self.base)
        p["storage"]["volume_encrypted"] = False
        self.assertIn("KFK-021", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_021_no_kms_envelope(self):
        p = copy.deepcopy(self.base)
        p["storage"]["kms_envelope_encryption"] = False
        self.assertIn("KFK-021", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_022_missing_producer_quota(self):
        p = copy.deepcopy(self.base)
        p["quotas"]["producer_byte_rate"] = 0
        self.assertIn("KFK-022", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_023_excessive_message_max_bytes(self):
        p = copy.deepcopy(self.base)
        p["broker_properties"]["message.max.bytes"] = "20971520"
        self.assertIn("KFK-023", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_023_missing_schema_validation(self):
        p = copy.deepcopy(self.base)
        p["schema_registry"]["broker_schema_validation_enabled"] = False
        self.assertIn("KFK-023", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_024_wildcard_consumer_group(self):
        p = copy.deepcopy(self.base)
        p["acls"].append({"principal": "User:svc", "resource_type": "GROUP", "resource_name": "*", "operation": "READ"})
        self.assertIn("KFK-024", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_025_unauth_jmx(self):
        p = copy.deepcopy(self.base)
        p["jmx"]["authenticate"] = False
        self.assertIn("KFK-025", _rule_ids(audit_kafka_posture(p)))

    def test_kfk_025_jmx_disabled_passes(self):
        p = copy.deepcopy(self.base)
        p["jmx"] = {"enabled": False, "authenticate": False, "ssl": False}
        self.assertNotIn("KFK-025", _rule_ids(audit_kafka_posture(p)))


class TestRedisValkeyAuditor(unittest.TestCase):
    def setUp(self):
        self.base = build_hardened_redis_valkey_baseline()

    def test_rdv_catalog_has_25_rules(self):
        self.assertEqual(len(REDIS_VALKEY_RULES), 25)

    def test_rdv_hardened_baseline_scores_100(self):
        res = audit_redis_valkey_posture(self.base)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["rules_evaluated"], 25)

    def test_rdv_vulnerable_sample_triggers_all_25_rules(self):
        res = audit_redis_valkey_posture(build_vulnerable_redis_valkey_sample())
        self.assertEqual(res["score"], 0)
        self.assertEqual(_rule_ids(res), set(REDIS_VALKEY_RULES.keys()))

    def test_parse_redis_conf_basic(self):
        cfg = parse_redis_conf('# valkey.conf\nport 0\ntls-port 6380\ntls-protocols "TLSv1.3"\n')
        self.assertEqual(cfg["port"], "0")
        self.assertEqual(cfg["tls-port"], "6380")
        self.assertEqual(cfg["tls-protocols"], "TLSv1.3")

    def test_rdv_001_default_user_enabled(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][0]["enabled"] = True
        self.assertIn("RDV-001", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_001_default_user_omitted(self):
        p = copy.deepcopy(self.base)
        p["acl_users"] = [p["acl_users"][1]]
        self.assertIn("RDV-001", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_002_weak_requirepass(self):
        p = copy.deepcopy(self.base)
        p["config"]["requirepass"] = "weak123"
        self.assertIn("RDV-002", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_002_vault_ref_passes(self):
        p = copy.deepcopy(self.base)
        p["config"]["requirepass"] = "${vault:secret/valkey#pw}"
        self.assertNotIn("RDV-002", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_003_overprivileged_acl(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["keys"] = ["~*"]
        p["acl_users"][1]["commands"] = ["+@all"]
        self.assertIn("RDV-003", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_004_protected_mode_no(self):
        p = copy.deepcopy(self.base)
        p["config"]["protected-mode"] = "no"
        self.assertIn("RDV-004", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_005_wildcard_bind_ipv4(self):
        p = copy.deepcopy(self.base)
        p["config"]["bind"] = "0.0.0.0"
        self.assertIn("RDV-005", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_005_wildcard_bind_star(self):
        p = copy.deepcopy(self.base)
        p["config"]["bind"] = "* -::*"
        self.assertIn("RDV-005", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_006_plaintext_port_active(self):
        p = copy.deepcopy(self.base)
        p["config"]["port"] = "6379"
        self.assertIn("RDV-006", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_006_missing_tls_port(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-port"] = "0"
        self.assertIn("RDV-006", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_007_tls_12_allowed(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-protocols"] = "TLSv1.2 TLSv1.3"
        self.assertIn("RDV-007", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_008_tls_auth_clients_optional(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-auth-clients"] = "optional"
        self.assertIn("RDV-008", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_009_cluster_bus_unencrypted(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-cluster"] = "no"
        self.assertIn("RDV-009", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_009_standalone_skips_cluster_bus(self):
        p = copy.deepcopy(self.base)
        p["config"]["cluster-enabled"] = "no"
        p["config"]["tls-cluster"] = "no"
        self.assertNotIn("RDV-009", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_010_replication_unencrypted(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-replication"] = "no"
        self.assertIn("RDV-010", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_011_dangerous_commands_unblocked(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["commands"] = ["+@read", "+@write"]
        self.assertIn("RDV-011", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_011_explicit_flushall_allowed(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["commands"].append("+FLUSHALL")
        self.assertIn("RDV-011", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_012_module_command_enabled(self):
        p = copy.deepcopy(self.base)
        p["config"]["enable-module-command"] = "yes"
        self.assertIn("RDV-012", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_013_lua_timeout_too_high(self):
        p = copy.deepcopy(self.base)
        p["config"]["lua-time-limit"] = "5000"
        self.assertIn("RDV-013", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_013_app_eval_allowed(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["commands"].append("+EVAL")
        self.assertIn("RDV-013", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_014_missing_masteruser(self):
        p = copy.deepcopy(self.base)
        p["config"]["masteruser"] = ""
        self.assertIn("RDV-014", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_014_replicaof_allowed(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["commands"].append("+REPLICAOF")
        self.assertIn("RDV-014", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_015_missing_maxmemory(self):
        p = copy.deepcopy(self.base)
        p["config"]["maxmemory_bytes"] = "0"
        self.assertIn("RDV-015", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_015_noeviction_policy(self):
        p = copy.deepcopy(self.base)
        p["config"]["maxmemory-policy"] = "noeviction"
        self.assertIn("RDV-015", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_016_world_readable_dir(self):
        p = copy.deepcopy(self.base)
        p["persistence"]["dir_mode"] = "0755"
        self.assertIn("RDV-016", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_016_unencrypted_persistence(self):
        p = copy.deepcopy(self.base)
        p["persistence"]["volume_encrypted"] = False
        self.assertIn("RDV-016", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_017_protected_configs_enabled(self):
        p = copy.deepcopy(self.base)
        p["config"]["enable-protected-configs"] = "yes"
        self.assertIn("RDV-017", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_017_mutable_config_dir(self):
        p = copy.deepcopy(self.base)
        p["persistence"]["config_dir_immutable"] = False
        self.assertIn("RDV-017", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_018_sentinel_no_tls(self):
        p = copy.deepcopy(self.base)
        p["sentinel"]["tls_enabled"] = False
        self.assertIn("RDV-018", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_018_sentinel_disabled_passes(self):
        p = copy.deepcopy(self.base)
        p["sentinel"] = {"enabled": False, "tls_enabled": False, "acl_auth_enabled": False}
        self.assertNotIn("RDV-018", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_019_short_acllog(self):
        p = copy.deepcopy(self.base)
        p["config"]["acllog-max-len"] = "128"
        self.assertIn("RDV-019", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_019_short_slowlog(self):
        p = copy.deepcopy(self.base)
        p["config"]["slowlog-max-len"] = "128"
        self.assertIn("RDV-019", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_020_timeout_zero(self):
        p = copy.deepcopy(self.base)
        p["config"]["timeout"] = "0"
        self.assertIn("RDV-020", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_020_maxclients_too_high(self):
        p = copy.deepcopy(self.base)
        p["config"]["maxclients"] = "25000"
        self.assertIn("RDV-020", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_021_tls_session_caching_enabled(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-session-caching"] = "yes"
        self.assertIn("RDV-021", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_021_weak_ciphersuite(self):
        p = copy.deepcopy(self.base)
        p["config"]["tls-ciphersuites"] = "TLS_AES_128_GCM_SHA256"
        self.assertIn("RDV-021", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_022_plaintext_masterauth(self):
        p = copy.deepcopy(self.base)
        p["config"]["masterauth"] = "hardcoded_repl_pass_1234567890"
        self.assertIn("RDV-022", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_023_wildcard_pubsub_channel(self):
        p = copy.deepcopy(self.base)
        p["acl_users"][1]["channels"] = ["&*"]
        self.assertIn("RDV-023", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_024_legacy_redis_6(self):
        p = copy.deepcopy(self.base)
        p["engine"] = {"name": "redis", "major": 6, "minor": 2}
        self.assertIn("RDV-024", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_024_redis_74_passes(self):
        p = copy.deepcopy(self.base)
        p["engine"] = {"name": "redis", "major": 7, "minor": 4}
        self.assertNotIn("RDV-024", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_025_pod_root_user(self):
        p = copy.deepcopy(self.base)
        p["pod_security"]["run_as_non_root"] = False
        self.assertIn("RDV-025", _rule_ids(audit_redis_valkey_posture(p)))

    def test_rdv_025_pod_unconfined_seccomp(self):
        p = copy.deepcopy(self.base)
        p["pod_security"]["seccomp_profile"] = "Unconfined"
        self.assertIn("RDV-025", _rule_ids(audit_redis_valkey_posture(p)))


class TestISO27001AnnexAAuditor(unittest.TestCase):
    def setUp(self):
        self.ref = "2026-12-10"
        self.base = build_hardened_iso27001_baseline(self.ref)

    def test_iso_catalog_has_25_rules(self):
        self.assertEqual(len(ISO27001_RULES), 25)
        self.assertEqual(ANNEX_A_2022_TOTAL, 93)

    def test_iso_hardened_baseline_scores_100(self):
        res = audit_iso27001_posture(self.base, reference_date=self.ref)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["rules_evaluated"], 25)

    def test_iso_vulnerable_sample_triggers_all_25_rules(self):
        res = audit_iso27001_posture(build_vulnerable_iso27001_sample(), reference_date=self.ref)
        self.assertEqual(res["score"], 0)
        self.assertEqual(_rule_ids(res), set(ISO27001_RULES.keys()))

    def test_iso_001_incomplete_soa_count(self):
        p = copy.deepcopy(self.base)
        p["soa"]["controls_covered"] = 90
        self.assertIn("ISO-001", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_001_missing_justifications(self):
        p = copy.deepcopy(self.base)
        p["soa"]["missing_justifications"] = 1
        self.assertIn("ISO-001", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_001_theme_count_mismatch(self):
        p = copy.deepcopy(self.base)
        p["soa"]["theme_counts"]["A.8_Technological"] = 33
        self.assertIn("ISO-001", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_002_rtp_unlinked(self):
        p = copy.deepcopy(self.base)
        p["risk_treatment_plan"]["linked_to_soa"] = False
        self.assertIn("ISO-002", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_002_rtp_unassigned_risks(self):
        p = copy.deepcopy(self.base)
        p["risk_treatment_plan"]["unassigned_risks"] = 2
        self.assertIn("ISO-002", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_003_stale_policy(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["policy_last_approved_date"] = "2025-11-01"
        self.assertIn("ISO-003", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_003_unsigned_policy(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["executive_signed"] = False
        self.assertIn("ISO-003", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_004_no_threat_intel(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["threat_intel_feed_active"] = False
        self.assertIn("ISO-004", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_004_slow_threat_triage(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["threat_triage_sla_hours"] = 48
        self.assertIn("ISO-004", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_005_overdue_access_review(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["last_privileged_access_review_date"] = "2026-08-01"
        self.assertIn("ISO-005", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_006_missing_cloud_matrix(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["cloud_shared_responsibility_documented"] = False
        self.assertIn("ISO-006", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_006_untested_cloud_exit(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["cloud_exit_plan_tested"] = False
        self.assertIn("ISO-006", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_007_overdue_ir_drill(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["last_ir_tabletop_date"] = "2026-05-01"
        self.assertIn("ISO-007", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_008_overdue_backup_restore(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["last_backup_restore_test_date"] = "2026-08-01"
        self.assertIn("ISO-008", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_008_rpo_rto_unverified(self):
        p = copy.deepcopy(self.base)
        p["organizational_a5"]["rpo_rto_verified"] = False
        self.assertIn("ISO-008", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_009_low_training_pct(self):
        p = copy.deepcopy(self.base)
        p["people_a6"]["security_training_completion_pct"] = 95.0
        self.assertIn("ISO-009", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_009_low_screening_pct(self):
        p = copy.deepcopy(self.base)
        p["people_a6"]["pre_employment_screening_pct"] = 97.5
        self.assertIn("ISO-009", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_010_slow_offboarding(self):
        p = copy.deepcopy(self.base)
        p["people_a6"]["max_offboarding_revocation_hours"] = 36.0
        self.assertIn("ISO-010", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_010_no_scim(self):
        p = copy.deepcopy(self.base)
        p["people_a6"]["scim_auto_deprovision"] = False
        self.assertIn("ISO-010", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_011_short_cctv_retention(self):
        p = copy.deepcopy(self.base)
        p["physical_a7"]["cctv_retention_days"] = 60
        self.assertIn("ISO-011", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_012_missing_erasure_certs(self):
        p = copy.deepcopy(self.base)
        p["physical_a7"]["nist_800_88_erasure_certs"] = False
        self.assertIn("ISO-012", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_013_standing_admins(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["standing_admin_accounts"] = 1
        self.assertIn("ISO-013", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_013_jit_disabled(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["jit_privileged_access"] = False
        self.assertIn("ISO-013", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_014_no_fido2_mfa(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["fido2_mfa_enforced"] = False
        self.assertIn("ISO-014", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_015_overdue_critical_cve(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["overdue_critical_cves"] = 1
        self.assertIn("ISO-015", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_015_overdue_high_cve(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["overdue_high_cves"] = 2
        self.assertIn("ISO-015", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_016_no_iac_drift_detection(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["iac_drift_detection_enabled"] = False
        self.assertIn("ISO-016", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_017_no_pii_deletion(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["pii_deletion_automated"] = False
        self.assertIn("ISO-017", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_017_no_nonprod_masking(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["nonprod_data_masking_enforced"] = False
        self.assertIn("ISO-017", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_018_dlp_disabled(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["dlp_egress_enabled"] = False
        self.assertIn("ISO-018", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_018_secret_scanning_disabled(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["ci_secret_scanning_enabled"] = False
        self.assertIn("ISO-018", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_019_no_worm_logs(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["worm_audit_log_sink"] = False
        self.assertIn("ISO-019", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_019_no_siem_alerting(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["siem_realtime_alerting"] = False
        self.assertIn("ISO-019", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_020_clock_drift_too_high(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["max_clock_drift_ms"] = 85.0
        self.assertIn("ISO-020", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_020_no_nts_or_ptp(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["nts_or_ptp_enabled"] = False
        self.assertIn("ISO-020", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_021_no_zero_trust_seg(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["zero_trust_segmentation"] = False
        self.assertIn("ISO-021", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_022_deprecated_sha1(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["active_crypto_algorithms"].append("SHA-1")
        self.assertIn("ISO-022", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_022_no_kms_rotation(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["kms_key_rotation_enabled"] = False
        self.assertIn("ISO-022", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_023_no_sarif_gate(self):
        p = copy.deepcopy(self.base)
        p["technological_a8"]["sast_sarif_gate_enforced"] = False
        self.assertIn("ISO-023", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_024_stale_evidence(self):
        p = copy.deepcopy(self.base)
        p["continuous_evidence"]["last_automated_collection_date"] = "2026-10-01"
        self.assertIn("ISO-024", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_024_unverified_sha256_manifest(self):
        p = copy.deepcopy(self.base)
        p["continuous_evidence"]["sha256_manifest_verified"] = False
        self.assertIn("ISO-024", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_025_expired_waiver(self):
        p = copy.deepcopy(self.base)
        p["waivers"][0]["expires_on"] = "2026-12-01"
        self.assertIn("ISO-025", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_025_waiver_missing_ciso(self):
        p = copy.deepcopy(self.base)
        p["waivers"][0]["ciso_approved"] = False
        self.assertIn("ISO-025", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_025_waiver_missing_compensating_control(self):
        p = copy.deepcopy(self.base)
        p["waivers"][0]["compensating_control"] = "   "
        self.assertIn("ISO-025", _rule_ids(audit_iso27001_posture(p, self.ref)))

    def test_iso_025_empty_waivers_passes(self):
        p = copy.deepcopy(self.base)
        p["waivers"] = []
        self.assertNotIn("ISO-025", _rule_ids(audit_iso27001_posture(p, self.ref)))


class TestUnifiedGateAndCompoundChains(unittest.TestCase):
    def setUp(self):
        self.ref = "2026-12-10"
        self.hardened = build_hardened_unified_bundle(self.ref)
        self.vuln = build_vulnerable_unified_bundle()

    def test_unified_hardened_passes_100(self):
        rep = evaluate_unified_bundle(self.hardened, self.ref)
        self.assertEqual(rep["rules_evaluated"], 75)
        self.assertEqual(rep["total_findings"], 0)
        self.assertEqual(rep["compound_chain_count"], 0)
        self.assertEqual(rep["unified_score"], 100)
        self.assertEqual(rep["gate_status"], "PASS")
        self.assertEqual(rep["exit_code"], 0)

    def test_unified_vulnerable_fails_all_75_and_5_chains(self):
        rep = evaluate_unified_bundle(self.vuln, self.ref)
        self.assertEqual(rep["rules_evaluated"], 75)
        self.assertEqual(rep["total_findings"], 75)
        self.assertEqual(rep["compound_chain_count"], 5)
        self.assertEqual(rep["unified_score"], 0)
        self.assertEqual(rep["gate_status"], "FAIL")
        self.assertEqual(rep["exit_code"], 2)

    def test_compound_chain_catalog_count(self):
        self.assertEqual(len(COMPOUND_CHAINS), 5)

    def test_kri_x01_triggers_on_plaintext_kafka_and_no_worm(self):
        b = copy.deepcopy(self.hardened)
        b["kafka"]["broker_properties"]["listeners"] = "PLAINTEXT://0.0.0.0:9092"
        b["iso27001"]["technological_a8"]["worm_audit_log_sink"] = False
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertIn("KRI-X01", cids)

    def test_kri_x01_does_not_trigger_on_single_leg(self):
        b = copy.deepcopy(self.hardened)
        b["kafka"]["broker_properties"]["listeners"] = "PLAINTEXT://0.0.0.0:9092"
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertNotIn("KRI-X01", cids)

    def test_kri_x02_triggers_on_cache_rce_triad(self):
        b = copy.deepcopy(self.hardened)
        b["redis_valkey"]["acl_users"][0]["enabled"] = True
        b["redis_valkey"]["config"]["bind"] = "0.0.0.0"
        b["redis_valkey"]["acl_users"][1]["commands"] = ["+@read", "+@write"]
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertIn("KRI-X02", cids)

    def test_kri_x02_partial_does_not_trigger(self):
        b = copy.deepcopy(self.hardened)
        b["redis_valkey"]["acl_users"][0]["enabled"] = True
        b["redis_valkey"]["config"]["bind"] = "0.0.0.0"
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertNotIn("KRI-X02", cids)

    def test_kri_x03_triggers_on_east_west_unencrypted(self):
        b = copy.deepcopy(self.hardened)
        b["kafka"]["broker_properties"]["security.inter.broker.protocol"] = "PLAINTEXT"
        b["redis_valkey"]["config"]["tls-replication"] = "no"
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertIn("KRI-X03", cids)

    def test_kri_x04_triggers_on_pii_retention_and_missing_deletion(self):
        b = copy.deepcopy(self.hardened)
        b["kafka"]["topics"][0]["retention_ms"] = -1
        b["iso27001"]["technological_a8"]["pii_deletion_automated"] = False
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertIn("KRI-X04", cids)

    def test_kri_x05_triggers_on_governance_collapse(self):
        b = copy.deepcopy(self.hardened)
        b["iso27001"]["waivers"][0]["expires_on"] = "2026-01-01"
        b["iso27001"]["technological_a8"]["sast_sarif_gate_enforced"] = False
        b["kafka"]["acls"].append({"principal": "User:*", "resource_type": "TOPIC", "resource_name": "*", "operation": "ALL"})
        rep = evaluate_unified_bundle(b, self.ref)
        cids = {c["chain_id"] for c in rep["compound_chains"]}
        self.assertIn("KRI-X05", cids)

    def test_correlate_empty_findings(self):
        self.assertEqual(correlate_compound_chains([]), [])

    def test_medium_only_finding_keeps_pass_gate(self):
        b = copy.deepcopy(self.hardened)
        b["kafka"]["broker_properties"]["auto.create.topics.enable"] = "true"
        rep = evaluate_unified_bundle(b, self.ref)
        self.assertEqual(rep["total_findings"], 1)
        self.assertEqual(rep["gate_status"], "PASS")
        self.assertEqual(rep["exit_code"], 0)
        self.assertLess(rep["unified_score"], 100)

    def test_sarif_210_structure_hardened(self):
        rep = evaluate_unified_bundle(self.hardened, self.ref)
        sarif = emit_sarif_210(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 80)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_sarif_210_structure_vulnerable(self):
        rep = evaluate_unified_bundle(self.vuln, self.ref)
        sarif = emit_sarif_210(rep)
        self.assertEqual(len(sarif["runs"][0]["results"]), 80)
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("KFK-001", rule_ids)
        self.assertIn("RDV-001", rule_ids)
        self.assertIn("ISO-001", rule_ids)
        self.assertIn("KRI-X01", rule_ids)
        self.assertIn("KRI-X05", rule_ids)

    def test_sarif_json_serializable(self):
        rep = evaluate_unified_bundle(self.vuln, self.ref)
        encoded = json.dumps(emit_sarif_210(rep))
        decoded = json.loads(encoded)
        self.assertEqual(decoded["version"], "2.1.0")

    def test_pr_markdown_hardened(self):
        rep = evaluate_unified_bundle(self.hardened, self.ref)
        md = render_pr_markdown(rep)
        self.assertIn("PASS", md)
        self.assertIn("100/100", md)
        self.assertIn("LS-106 / tool_221", md)
        self.assertIn("LS-107 / tool_222", md)
        self.assertIn("LS-108 / tool_223", md)

    def test_pr_markdown_vulnerable_lists_chains(self):
        rep = evaluate_unified_bundle(self.vuln, self.ref)
        md = render_pr_markdown(rep)
        self.assertIn("FAIL", md)
        self.assertIn("KRI-X01", md)
        self.assertIn("KRI-X05", md)

    def test_cli_baseline_json_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--baseline", "--format", "json", "--ref-date", self.ref])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["unified_score"], 100)

    def test_cli_baseline_markdown_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--baseline", "--format", "markdown", "--ref-date", self.ref])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", buf.getvalue())

    def test_cli_vulnerable_sarif_exit_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--vulnerable", "--format", "sarif", "--ref-date", self.ref])
        self.assertEqual(rc, 2)
        sarif = json.loads(buf.getvalue())
        self.assertEqual(len(sarif["runs"][0]["results"]), 80)

    def test_cli_bundle_file_roundtrip(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(self.hardened, tf)
            tpath = tf.name
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--bundle", tpath, "--format", "json", "--ref-date", self.ref])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["gate_status"], "PASS")
        finally:
            os.remove(tpath)

    def test_deterministic_idempotency(self):
        r1 = evaluate_unified_bundle(self.vuln, self.ref)
        r2 = evaluate_unified_bundle(self.vuln, self.ref)
        self.assertEqual(r1, r2)

    def test_waiver_future_reference_date_triggers_expiry(self):
        rep = evaluate_unified_bundle(self.hardened, reference_date="2027-03-01")
        ids = {f["rule_id"] for f in rep["all_findings"]}
        self.assertIn("ISO-025", ids)
        self.assertEqual(rep["exit_code"], 2)


# Programmatically register granular per-rule metadata & severity invariant checks (75 extra tests -> 195+ total)
def _register_rule_invariants():
    for rid, meta in KAFKA_RULES.items():
        def _make_k(rule_id=rid, m=meta):
            def _t(self):
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(m["title"])
                self.assertTrue(m["iso"].startswith("A."))
                res = audit_kafka_posture(build_vulnerable_kafka_sample())
                f = next(x for x in res["findings"] if x["rule_id"] == rule_id)
                self.assertTrue(f["remediation"])
            return _t
        setattr(TestKafkaSecurityAuditor, f"test_invariant_{rid.lower().replace('-', '_')}", _make_k())

    for rid, meta in REDIS_VALKEY_RULES.items():
        def _make_r(rule_id=rid, m=meta):
            def _t(self):
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(m["title"])
                self.assertTrue(m["iso"].startswith("A."))
                res = audit_redis_valkey_posture(build_vulnerable_redis_valkey_sample())
                f = next(x for x in res["findings"] if x["rule_id"] == rule_id)
                self.assertTrue(f["remediation"])
            return _t
        setattr(TestRedisValkeyAuditor, f"test_invariant_{rid.lower().replace('-', '_')}", _make_r())

    for rid, meta in ISO27001_RULES.items():
        def _make_i(rule_id=rid, m=meta):
            def _t(self):
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(m["title"])
                self.assertTrue(m["iso"])
                res = audit_iso27001_posture(build_vulnerable_iso27001_sample(), "2026-12-10")
                f = next(x for x in res["findings"] if x["rule_id"] == rule_id)
                self.assertTrue(f["remediation"])
            return _t
        setattr(TestISO27001AnnexAAuditor, f"test_invariant_{rid.lower().replace('-', '_')}", _make_i())


_register_rule_invariants()


if __name__ == "__main__":
    unittest.main()
