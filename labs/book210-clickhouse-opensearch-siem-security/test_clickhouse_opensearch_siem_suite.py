#!/usr/bin/env python3
"""
Deterministic Verification Test Suite for Book210_EN
====================================================
Tests all 45 security rules across:
  - Pillar I:   clickhouse_vector_auditor.py       (CHVC-001..015 | LS-121 / tool_261)
  - Pillar II:  opensearch_rbac_auditor.py         (OSES-001..015 | LS-123 / tool_263)
  - Pillar III: siem_pipeline_integrity_auditor.py (SIEM-001..015 | LS-115 ($799))
  - Unified:    unified_siem_sarif_gate.py         (COS-001..006 + OASIS SARIF 2.1.0 + CLI)

Zero third-party dependencies. Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_clickhouse_opensearch_siem_suite.py
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

import clickhouse_vector_auditor as chvc
import opensearch_rbac_auditor as oses
import siem_pipeline_integrity_auditor as siem
import unified_siem_sarif_gate as gate


def _rule_ids(findings: list[Any]) -> set[str]:
    return {f["rule_id"] if isinstance(f, dict) else f.rule_id for f in findings}


def _build_valid_hash_chain(events: list[dict[str, Any]], genesis: str = "0" * 64) -> tuple[list[dict[str, Any]], str]:
    chained: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []
    prev = genesis
    for ev in events:
        item = dict(ev)
        item["prev_hash"] = prev
        h = siem.canonical_event_hash(item, prev)
        item["entry_hash"] = h
        chained.append(item)
        leaf_hashes.append(h)
        prev = h
    return chained, siem.compute_merkle_root(leaf_hashes)


# ===========================================================================
# PILLAR I TESTS: ClickHouse & Vector (CHVC-001..CHVC-015) — 66 tests
# ===========================================================================


class TestClickHouseVectorAuditor(unittest.TestCase):
    def test_rules_catalog_has_15_chvc_rules(self) -> None:
        self.assertEqual(len(chvc.RULES), 15)
        for i in range(1, 16):
            self.assertIn(f"CHVC-{i:03d}", chvc.RULES)

    # --- CHVC-001: Default / Weak Auth ---
    def test_chvc001_xml_empty_password_triggers(self) -> None:
        xml = "<clickhouse><users><default><password></password></default></users></clickhouse>"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_xml_no_password_tag_triggers(self) -> None:
        xml = "<clickhouse><users><ingest><no_password/></ingest></users></clickhouse>"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_xml_plaintext_password_triggers(self) -> None:
        xml = "<clickhouse><users><analyst><password>SuperSecret123!</password></analyst></users></clickhouse>"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_xml_missing_all_auth_elements_triggers(self) -> None:
        xml = "<clickhouse><users><ghost><profile>readonly</profile></ghost></users></clickhouse>"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_xml_sha256_password_passes(self) -> None:
        xml = (
            "<clickhouse><users><siem_ingest>"
            "<password_sha256_hex>9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</password_sha256_hex>"
            "<networks><ip>10.20.0.0/16</ip></networks>"
            "</siem_ingest></users></clickhouse>"
        )
        self.assertNotIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_xml_mtls_ssl_certificates_passes(self) -> None:
        xml = (
            "<clickhouse><users><vector_edge>"
            "<ssl_certificates><common_name>vector-prod.internal</common_name></ssl_certificates>"
            "</vector_edge></users></clickhouse>"
        )
        self.assertNotIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc001_sql_create_user_no_password_triggers(self) -> None:
        sql = "CREATE USER bad_bot IDENTIFIED WITH no_password;"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc001_sql_plaintext_password_triggers(self) -> None:
        sql = "CREATE USER svc IDENTIFIED WITH plaintext_password BY 'hunter2';"
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc001_sql_sha256_hash_passes(self) -> None:
        sql = "CREATE USER svc_siem IDENTIFIED WITH sha256_hash BY 'abcd1234' HOST IP '10.10.1.5';"
        self.assertNotIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    # --- CHVC-002: 0.0.0.0 / Plaintext 8123 / 9000 ---
    def test_chvc002_xml_listen_host_ipv4_wildcard_triggers(self) -> None:
        xml = "<clickhouse><listen_host>0.0.0.0</listen_host><https_port>8443</https_port></clickhouse>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc002_xml_listen_host_ipv6_wildcard_triggers(self) -> None:
        xml = "<clickhouse><listen_host>::</listen_host><https_port>8443</https_port></clickhouse>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc002_xml_plaintext_http_8123_only_triggers(self) -> None:
        xml = "<clickhouse><listen_host>10.0.1.10</listen_host><http_port>8123</http_port></clickhouse>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc002_xml_plaintext_tcp_9000_only_triggers(self) -> None:
        xml = "<clickhouse><listen_host>10.0.1.10</listen_host><tcp_port>9000</tcp_port></clickhouse>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc002_xml_user_networks_slash_zero_triggers(self) -> None:
        xml = "<clickhouse><users><svc><password_sha256_hex>abc</password_sha256_hex><networks><ip>::/0</ip></networks></svc></users></clickhouse>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc002_sql_host_any_triggers(self) -> None:
        sql = "CREATE USER soc_user IDENTIFIED WITH bcrypt_hash BY '$2b$12$xyz' HOST ANY;"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc002_xml_private_https_and_secure_tcp_passes(self) -> None:
        xml = (
            "<clickhouse><listen_host>10.20.4.15</listen_host>"
            "<https_port>8443</https_port><tcp_port_secure>9440</tcp_port_secure>"
            "<openSSL><server><verificationMode>strict</verificationMode>"
            "<disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL>"
            "</clickhouse>"
        )
        self.assertNotIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    # --- CHVC-003: TLS 1.3 & mTLS & Keeper ---
    def test_chvc003_xml_missing_openssl_block_triggers(self) -> None:
        xml = "<clickhouse><https_port>8443</https_port></clickhouse>"
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc003_xml_verification_mode_none_triggers(self) -> None:
        xml = (
            "<clickhouse><https_port>8443</https_port>"
            "<openSSL><server><verificationMode>none</verificationMode>"
            "<disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL>"
            "</clickhouse>"
        )
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc003_xml_legacy_tlsv11_allowed_triggers(self) -> None:
        xml = (
            "<clickhouse><https_port>8443</https_port>"
            "<openSSL><server><verificationMode>strict</verificationMode>"
            "<disableProtocols>sslv2,sslv3</disableProtocols></server></openSSL>"
            "</clickhouse>"
        )
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc003_xml_interserver_http_without_https_triggers(self) -> None:
        xml = (
            "<clickhouse><interserver_http_port>9009</interserver_http_port>"
            "<openSSL><server><verificationMode>strict</verificationMode>"
            "<disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL></clickhouse>"
        )
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc003_xml_keeper_insecure_raft_triggers(self) -> None:
        xml = (
            "<clickhouse><keeper_server><tcp_port>9181</tcp_port>"
            "<raft_configuration><secure>false</secure></raft_configuration></keeper_server>"
            "<openSSL><server><verificationMode>strict</verificationMode>"
            "<disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL></clickhouse>"
        )
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "keeper.xml")))

    def test_chvc003_xml_hardened_mtls_and_keeper_passes(self) -> None:
        xml = (
            "<clickhouse><https_port>8443</https_port><tcp_port_secure>9440</tcp_port_secure>"
            "<interserver_https_port>9010</interserver_https_port>"
            "<keeper_server><tcp_port_secure>9281</tcp_port_secure>"
            "<raft_configuration><secure>true</secure></raft_configuration></keeper_server>"
            "<openSSL><server><verificationMode>strict</verificationMode>"
            "<disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL></clickhouse>"
        )
        self.assertNotIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    # --- CHVC-004: RBAC / access_management / GRANT ALL ---
    def test_chvc004_xml_default_access_management_triggers(self) -> None:
        xml = "<clickhouse><users><default><password_sha256_hex>abc</password_sha256_hex><access_management>1</access_management></default></users></clickhouse>"
        self.assertIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc004_sql_grant_all_wildcard_triggers(self) -> None:
        sql = "GRANT ALL ON *.* TO vector_ingest;"
        self.assertIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc004_sql_with_grant_option_non_admin_triggers(self) -> None:
        sql = "GRANT SELECT ON siem.events TO soc_analyst WITH GRANT OPTION;"
        self.assertIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc004_sql_least_privilege_grant_passes(self) -> None:
        sql = "GRANT INSERT ON siem.security_events TO vector_ingest_role;"
        self.assertNotIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    # --- CHVC-005: Row Policies ---
    def test_chvc005_sql_multi_tenant_table_without_row_policy_triggers(self) -> None:
        sql = (
            "CREATE TABLE siem.auth_logs (tenant_id LowCardinality(String), event_time DateTime64(3) CODEC(Delta, ZSTD(3))) "
            "ENGINE = ReplicatedMergeTree() ORDER BY (tenant_id, event_time) TTL event_time + INTERVAL 90 DAY;"
        )
        self.assertIn("CHVC-005", _rule_ids(chvc.audit_clickhouse_sql(sql, "schema.sql")))

    def test_chvc005_sql_permissive_using_1_row_policy_triggers(self) -> None:
        sql = "CREATE ROW POLICY open_rp ON siem.auth_logs FOR SELECT USING 1 TO analyst_role;"
        self.assertIn("CHVC-005", _rule_ids(chvc.audit_clickhouse_sql(sql, "schema.sql")))

    def test_chvc005_sql_restrictive_tenant_row_policy_passes(self) -> None:
        sql = (
            "CREATE TABLE siem.auth_logs (tenant_id LowCardinality(String), event_time DateTime64(3) CODEC(Delta, ZSTD(3))) "
            "ENGINE = ReplicatedMergeTree() ORDER BY (tenant_id, event_time) TTL event_time + INTERVAL 90 DAY;\n"
            "CREATE ROW POLICY tenant_a_iso ON siem.auth_logs AS RESTRICTIVE FOR SELECT USING tenant_id = 'tenant_a' TO role_tenant_a;"
        )
        self.assertNotIn("CHVC-005", _rule_ids(chvc.audit_clickhouse_sql(sql, "schema.sql")))

    # --- CHVC-006: MergeTree TTL & Codecs ---
    def test_chvc006_sql_siem_table_missing_ttl_triggers(self) -> None:
        sql = (
            "CREATE TABLE siem.cloudtrail_events (event_time DateTime CODEC(Delta, ZSTD(3)), msg String CODEC(ZSTD(3))) "
            "ENGINE = MergeTree() ORDER BY event_time;"
        )
        self.assertIn("CHVC-006", _rule_ids(chvc.audit_clickhouse_sql(sql, "ddl.sql")))

    def test_chvc006_sql_siem_table_missing_codec_triggers(self) -> None:
        sql = (
            "CREATE TABLE siem.edr_logs (event_time DateTime, msg String) "
            "ENGINE = MergeTree() ORDER BY event_time TTL event_time + INTERVAL 180 DAY;"
        )
        self.assertIn("CHVC-006", _rule_ids(chvc.audit_clickhouse_sql(sql, "ddl.sql")))

    def test_chvc006_sql_siem_table_with_ttl_and_zstd_passes(self) -> None:
        sql = (
            "CREATE TABLE siem.edr_logs (event_time DateTime64(3) CODEC(Delta, ZSTD(3)), raw_log String CODEC(ZSTD(3))) "
            "ENGINE = ReplicatedMergeTree() ORDER BY event_time TTL event_time + INTERVAL 30 DAY TO VOLUME 'cold', event_time + INTERVAL 365 DAY;"
        )
        self.assertNotIn("CHVC-006", _rule_ids(chvc.audit_clickhouse_sql(sql, "ddl.sql")))

    def test_chvc006_json_unrestricted_mutations_triggers(self) -> None:
        inv = {"clickhouse": {"tables": [{"name": "siem.events", "ttl_days": 365, "compression_codec": "ZSTD(3)", "allow_unrestricted_mutations": True}]}}
        self.assertIn("CHVC-006", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "inv.json")))

    # --- CHVC-007: Query Complexity & Quotas ---
    def test_chvc007_xml_uncapped_profile_triggers(self) -> None:
        xml = "<clickhouse><profiles><analyst><max_memory_usage>0</max_memory_usage></analyst></profiles></clickhouse>"
        self.assertIn("CHVC-007", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc007_xml_empty_quota_interval_triggers(self) -> None:
        xml = "<clickhouse><users><u1><password_sha256_hex>a</password_sha256_hex></u1></users><quotas><default><interval><queries>0</queries><read_rows>0</read_rows></interval></default></quotas></clickhouse>"
        self.assertIn("CHVC-007", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc007_xml_bounded_profile_passes(self) -> None:
        xml = (
            "<clickhouse><profiles><analyst>"
            "<max_memory_usage>4294967296</max_memory_usage>"
            "<max_rows_to_read>50000000</max_rows_to_read>"
            "<max_execution_time>60</max_execution_time>"
            "</analyst></profiles></clickhouse>"
        )
        self.assertNotIn("CHVC-007", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc007_sql_quota_no_limits_triggers(self) -> None:
        sql = "CREATE QUOTA analyst_q FOR INTERVAL 1 HOUR NO LIMITS TO analyst_role;"
        self.assertIn("CHVC-007", _rule_ids(chvc.audit_clickhouse_sql(sql, "quotas.sql")))

    # --- CHVC-008: Vector VRL PII Redaction ---
    def test_chvc008_vector_toml_missing_pii_vrl_triggers(self) -> None:
        toml = """
[sources.app_logs]
type = "http_server"
address = "10.0.0.5:8080"
[sources.app_logs.tls]
enabled = true

[transforms.parse]
type = "remap"
inputs = ["app_logs"]
reroute_dropped = true
source = '.parsed = parse_json!(.message)'

[sinks.ch]
type = "clickhouse"
inputs = ["parse"]
endpoint = "https://ch.internal:8443"
[sinks.ch.buffer]
type = "disk"
when_full = "block"
max_size = 536870912
"""
        self.assertIn("CHVC-008", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc008_vector_toml_with_redact_vrl_passes(self) -> None:
        toml = """
[sources.app_logs]
type = "http_server"
address = "10.0.0.5:8080"
[sources.app_logs.tls]
enabled = true

[transforms.scrub_pii]
type = "remap"
inputs = ["app_logs"]
reroute_dropped = true
source = '''
.message = redact(.message, filters: ["pattern"], patterns: [r'\\b\\d{3}-\\d{2}-\\d{4}\\b'])
del(.password)
'''

[sinks.ch]
type = "clickhouse"
inputs = ["scrub_pii"]
endpoint = "https://ch.internal:8443"
[sinks.ch.buffer]
type = "disk"
when_full = "block"
max_size = 536870912
"""
        self.assertNotIn("CHVC-008", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc008_vector_yaml_missing_redaction_triggers(self) -> None:
        yml = """
sources:
  syslog_in:
    type: syslog
    tls:
      enabled: true
sinks:
  ch_out:
    type: clickhouse
    endpoint: https://ch.internal:8443
    buffer:
      type: disk
      when_full: block
"""
        self.assertIn("CHVC-008", _rule_ids(chvc.audit_vector_yaml(yml, "vector.yaml")))

    # --- CHVC-009: Vector Disk Buffer Backpressure ---
    def test_chvc009_vector_memory_buffer_triggers(self) -> None:
        toml = """
[sinks.ch_siem]
type = "clickhouse"
inputs = ["scrub"]
endpoint = "https://ch.internal:8443"
[sinks.ch_siem.buffer]
type = "memory"
when_full = "block"
"""
        self.assertIn("CHVC-009", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc009_vector_drop_newest_triggers(self) -> None:
        toml = """
[sinks.ch_siem]
type = "clickhouse"
inputs = ["scrub"]
endpoint = "https://ch.internal:8443"
[sinks.ch_siem.buffer]
type = "disk"
when_full = "drop_newest"
"""
        self.assertIn("CHVC-009", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc009_vector_missing_buffer_block_triggers(self) -> None:
        toml = """
[sinks.os_siem]
type = "elasticsearch"
inputs = ["scrub"]
endpoints = ["https://os.internal:9200"]
"""
        self.assertIn("CHVC-009", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc009_vector_disk_block_buffer_passes(self) -> None:
        toml = """
[sinks.ch_siem]
type = "clickhouse"
inputs = ["scrub"]
endpoint = "https://ch.internal:8443"
[sinks.ch_siem.buffer]
type = "disk"
when_full = "block"
max_size = 1073741824
"""
        self.assertNotIn("CHVC-009", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    # --- CHVC-010: Vector TLS & Cert Verification ---
    def test_chvc010_vector_plaintext_http_sink_triggers(self) -> None:
        toml = """
[sinks.ch_siem]
type = "clickhouse"
endpoint = "http://10.0.2.10:8123"
[sinks.ch_siem.buffer]
type = "disk"
when_full = "block"
"""
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc010_vector_verify_certificate_false_triggers(self) -> None:
        toml = """
[sinks.ch_siem]
type = "clickhouse"
endpoint = "https://ch.internal:8443"
[sinks.ch_siem.tls]
verify_certificate = false
[sinks.ch_siem.buffer]
type = "disk"
when_full = "block"
"""
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc010_vector_plaintext_syslog_source_triggers(self) -> None:
        toml = """
[sources.net_syslog]
type = "syslog"
address = "0.0.0.0:514"
"""
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc010_vector_tls_verified_passes(self) -> None:
        toml = """
[sources.net_syslog]
type = "syslog"
address = "10.0.0.5:6514"
[sources.net_syslog.tls]
enabled = true
verify_certificate = true
[sinks.ch_siem]
type = "clickhouse"
endpoint = "https://ch.internal:8443"
[sinks.ch_siem.tls]
enabled = true
verify_certificate = true
verify_hostname = true
[sinks.ch_siem.buffer]
type = "disk"
when_full = "block"
"""
        self.assertNotIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    # --- CHVC-011: DLQ Isolation ---
    def test_chvc011_vector_drop_on_error_without_reroute_triggers(self) -> None:
        toml = """
[transforms.parse_logs]
type = "remap"
drop_on_error = true
source = '.msg = redact(.message, filters: ["pattern"])'
"""
        self.assertIn("CHVC-011", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    def test_chvc011_vector_reroute_dropped_and_dlq_sink_passes(self) -> None:
        toml = """
[transforms.parse_logs]
type = "remap"
drop_on_error = true
reroute_dropped = true
source = '.msg = redact(.message, filters: ["pattern"])'

[sinks.siem_dlq]
type = "aws_s3"
inputs = ["parse_logs.dropped"]
"""
        self.assertNotIn("CHVC-011", _rule_ids(chvc.audit_vector_toml(toml, "vector.toml")))

    # --- CHVC-012: System Audit Logs ---
    def test_chvc012_xml_query_log_removed_triggers(self) -> None:
        xml = "<clickhouse><query_log remove='1'/></clickhouse>"
        self.assertIn("CHVC-012", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc012_xml_session_log_missing_ttl_triggers(self) -> None:
        xml = "<clickhouse><session_log><database>system</database><table>session_log</table></session_log></clickhouse>"
        self.assertIn("CHVC-012", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc012_xml_profile_log_queries_zero_triggers(self) -> None:
        xml = "<clickhouse><profiles><p1><max_memory_usage>100</max_memory_usage><max_rows_to_read>100</max_rows_to_read><max_execution_time>10</max_execution_time><log_queries>0</log_queries></p1></profiles></clickhouse>"
        self.assertIn("CHVC-012", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc012_xml_persistent_query_and_session_log_passes(self) -> None:
        xml = (
            "<clickhouse>"
            "<query_log><database>system</database><table>query_log</table><ttl>event_date + INTERVAL 180 DAY DELETE</ttl></query_log>"
            "<session_log><database>system</database><table>session_log</table><ttl>event_date + INTERVAL 180 DAY DELETE</ttl></session_log>"
            "</clickhouse>"
        )
        self.assertNotIn("CHVC-012", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    # --- CHVC-013: External Table Functions / Introspection ---
    def test_chvc013_xml_introspection_enabled_triggers(self) -> None:
        xml = "<clickhouse><profiles><analyst><max_memory_usage>1</max_memory_usage><max_rows_to_read>1</max_rows_to_read><max_execution_time>1</max_execution_time><allow_introspection_functions>1</allow_introspection_functions></analyst></profiles></clickhouse>"
        self.assertIn("CHVC-013", _rule_ids(chvc.audit_clickhouse_xml(xml, "users.xml")))

    def test_chvc013_xml_wildcard_remote_url_allow_hosts_triggers(self) -> None:
        xml = "<clickhouse><remote_url_allow_hosts><host_regexp>.*</host_regexp></remote_url_allow_hosts></clickhouse>"
        self.assertIn("CHVC-013", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc013_sql_grant_url_file_triggers(self) -> None:
        sql = "GRANT URL, FILE ON *.* TO analyst_role;"
        self.assertIn("CHVC-013", _rule_ids(chvc.audit_clickhouse_sql(sql, "rbac.sql")))

    def test_chvc013_xml_strict_allow_hosts_passes(self) -> None:
        xml = "<clickhouse><remote_url_allow_hosts><host>siem-enrichment.corp.internal</host></remote_url_allow_hosts></clickhouse>"
        self.assertNotIn("CHVC-013", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    # --- CHVC-014: Inter-Server Secret & Keeper Auth ---
    def test_chvc014_xml_weak_interserver_password_triggers(self) -> None:
        xml = "<clickhouse><interserver_http_credentials><user>repl</user><password>changeme</password></interserver_http_credentials></clickhouse>"
        self.assertIn("CHVC-014", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc014_xml_remote_servers_missing_secret_triggers(self) -> None:
        xml = "<clickhouse><remote_servers><siem_cluster><shard><replica><host>ch1</host></replica></shard></siem_cluster></remote_servers></clickhouse>"
        self.assertIn("CHVC-014", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc014_xml_keeper_auth_disabled_triggers(self) -> None:
        xml = (
            "<clickhouse><keeper_server><tcp_port_secure>9281</tcp_port_secure>"
            "<raft_configuration><secure>true</secure></raft_configuration>"
            "<coordination_settings><auth_enabled>false</auth_enabled></coordination_settings>"
            "</keeper_server></clickhouse>"
        )
        self.assertIn("CHVC-014", _rule_ids(chvc.audit_clickhouse_xml(xml, "keeper.xml")))

    def test_chvc014_xml_strong_cluster_secret_passes(self) -> None:
        xml = "<clickhouse><remote_servers><siem_cluster><secret>8f2c9a71b4e60d3a5c1e9f8273a4b5c6d7e8f9a0</secret></siem_cluster></remote_servers></clickhouse>"
        self.assertNotIn("CHVC-014", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    # --- CHVC-015: S3 Cold Disk Encryption & Static Keys ---
    def test_chvc015_xml_s3_disk_hardcoded_secret_key_triggers(self) -> None:
        xml = (
            "<clickhouse><storage_configuration><disks><s3_cold>"
            "<type>s3</type><endpoint>https://s3.amazonaws.com/siem-cold/</endpoint>"
            "<access_key_id>AKIAEXAMPLE</access_key_id><secret_access_key>supersecretkey</secret_access_key>"
            "<sse_kms_key_id>arn:aws:kms:us-east-1:123456789012:key/abc</sse_kms_key_id>"
            "</s3_cold></disks></storage_configuration></clickhouse>"
        )
        self.assertIn("CHVC-015", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc015_xml_s3_disk_missing_sse_triggers(self) -> None:
        xml = (
            "<clickhouse><storage_configuration><disks><s3_cold>"
            "<type>s3</type><use_environment_credentials>true</use_environment_credentials>"
            "</s3_cold></disks></storage_configuration></clickhouse>"
        )
        self.assertIn("CHVC-015", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc015_xml_s3_disk_irsa_and_sse_kms_passes(self) -> None:
        xml = (
            "<clickhouse><storage_configuration><disks><s3_cold>"
            "<type>s3</type><use_environment_credentials>true</use_environment_credentials>"
            "<sse_kms_key_id>arn:aws:kms:us-east-1:123456789012:key/kms-siem</sse_kms_key_id>"
            "</s3_cold></disks></storage_configuration></clickhouse>"
        )
        self.assertNotIn("CHVC-015", _rule_ids(chvc.audit_clickhouse_xml(xml, "config.xml")))

    def test_chvc_malformed_xml_and_toml_gracefully_handled(self) -> None:
        self.assertEqual(chvc.audit_clickhouse_xml("<broken><xml", "bad.xml"), [])
        self.assertEqual(chvc.audit_vector_toml("not = [valid toml", "bad.toml"), [])


# ===========================================================================
# PILLAR II TESTS: OpenSearch & Elasticsearch (OSES-001..OSES-015) — 64 tests
# ===========================================================================


class TestOpenSearchRBACAuditor(unittest.TestCase):
    def test_rules_catalog_has_15_oses_rules(self) -> None:
        self.assertEqual(len(oses.RULES), 15)
        for i in range(1, 16):
            self.assertIn(f"OSES-{i:03d}", oses.RULES)

    # --- OSES-001: Transport / HTTP TLS ---
    def test_oses001_opensearch_transport_ssl_disabled_triggers(self) -> None:
        yml = "plugins.security.ssl.transport.enabled: false\nplugins.security.ssl.http.enabled: true\n"
        self.assertIn("OSES-001", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses001_opensearch_http_ssl_disabled_triggers(self) -> None:
        yml = "plugins.security.ssl.transport.enabled: true\nplugins.security.ssl.http.enabled: false\n"
        self.assertIn("OSES-001", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses001_opensearch_security_disabled_triggers(self) -> None:
        yml = "plugins.security.disabled: true\n"
        self.assertIn("OSES-001", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses001_elasticsearch_xpack_ssl_disabled_triggers(self) -> None:
        yml = "xpack.security.enabled: true\nxpack.security.transport.ssl.enabled: false\n"
        self.assertIn("OSES-001", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "elasticsearch.yml")))

    def test_oses001_both_tls_enabled_passes(self) -> None:
        yml = "plugins.security.ssl.transport.enabled: true\nplugins.security.ssl.http.enabled: true\n"
        self.assertNotIn("OSES-001", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    # --- OSES-002: Anonymous Access & Demo Certs ---
    def test_oses002_demo_certificates_enabled_triggers(self) -> None:
        yml = "plugins.security.allow_unsafe_democertificates: true\n"
        self.assertIn("OSES-002", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses002_anonymous_http_enabled_triggers(self) -> None:
        yml = "http.anonymous_auth_enabled: true\n"
        self.assertIn("OSES-002", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "config.yml")))

    def test_oses002_elasticsearch_anonymous_roles_triggers(self) -> None:
        yml = "xpack.security.authc.anonymous.roles: [siem_reader]\n"
        self.assertIn("OSES-002", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "elasticsearch.yml")))

    def test_oses002_anonymous_disabled_and_no_demo_certs_passes(self) -> None:
        yml = "plugins.security.allow_unsafe_democertificates: false\nhttp.anonymous_auth_enabled: false\n"
        self.assertNotIn("OSES-002", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    # --- OSES-003: Superadmin Wildcards ---
    def test_oses003_role_wildcard_cluster_permissions_triggers(self) -> None:
        yml = """
soc_engineer:
  cluster_permissions:
    - "*"
"""
        self.assertIn("OSES-003", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    def test_oses003_role_wildcard_index_and_actions_triggers(self) -> None:
        yml = """
ingest_svc:
  index_permissions:
    - index_patterns: ["*"]
      allowed_actions: ["*"]
"""
        self.assertIn("OSES-003", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    def test_oses003_roles_mapping_all_access_to_developers_triggers(self) -> None:
        yml = """
all_access:
  backend_roles:
    - "developers"
"""
        self.assertIn("OSES-003", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles_mapping.yml")))

    def test_oses003_roles_mapping_all_access_to_dedicated_breakglass_passes(self) -> None:
        yml = """
all_access:
  backend_roles:
    - "sec_breakglass_pim_group"
"""
        self.assertNotIn("OSES-003", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles_mapping.yml")))

    # --- OSES-004: Document-Level Security (DLS) ---
    def test_oses004_siem_analyst_role_missing_dls_triggers(self) -> None:
        yml = """
siem_tenant_analyst:
  index_permissions:
    - index_patterns: ["siem-events-*"]
      allowed_actions: ["read", "search"]
      fls: ["~ssn"]
"""
        self.assertIn("OSES-004", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    def test_oses004_siem_analyst_role_with_jwt_dls_passes(self) -> None:
        yml = """
siem_tenant_analyst:
  index_permissions:
    - index_patterns: ["siem-events-*"]
      dls: '{"term": {"tenant_id": "${attr.jwt.tenant_id}"}}'
      fls: ["~ssn", "~credit_card"]
      allowed_actions: ["read", "search"]
"""
        self.assertNotIn("OSES-004", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    # --- OSES-005: Field-Level Security (FLS) & Masking ---
    def test_oses005_siem_analyst_missing_fls_and_masked_fields_triggers(self) -> None:
        yml = """
soc_analyst_tier1:
  index_permissions:
    - index_patterns: ["security-logs-*"]
      dls: '{"term": {"tenant_id": "acme"}}'
      allowed_actions: ["read"]
"""
        self.assertIn("OSES-005", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    def test_oses005_siem_analyst_with_masked_fields_passes(self) -> None:
        yml = """
soc_analyst_tier1:
  index_permissions:
    - index_patterns: ["security-logs-*"]
      dls: '{"term": {"tenant_id": "acme"}}'
      masked_fields: ["ssn", "credit_card", "auth_token"]
      allowed_actions: ["read"]
"""
        self.assertNotIn("OSES-005", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    # --- OSES-006: ISM / ILM WORM Retention ---
    def test_oses006_ism_policy_missing_read_only_triggers(self) -> None:
        ism = {
            "policy": {
                "states": [
                    {"name": "hot", "actions": [{"rollover": {"min_size": "50gb"}}], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "180d"}}]},
                    {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
                ]
            }
        }
        self.assertIn("OSES-006", _rule_ids(oses.audit_opensearch_json(ism, "ism.json")))

    def test_oses006_ism_policy_short_delete_retention_triggers(self) -> None:
        ism = {
            "policy": {
                "states": [
                    {"name": "warm", "actions": [{"read_only": {}}, {"snapshot": {"repository": "s3_worm"}}], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "14d"}}]},
                    {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
                ]
            }
        }
        self.assertIn("OSES-006", _rule_ids(oses.audit_opensearch_json(ism, "ism.json")))

    def test_oses006_ism_policy_worm_snapshot_365d_passes(self) -> None:
        ism = {
            "policy": {
                "states": [
                    {"name": "hot", "actions": [{"rollover": {"min_size": "50gb"}}], "transitions": [{"state_name": "warm", "conditions": {"min_index_age": "7d"}}]},
                    {"name": "warm", "actions": [{"read_only": {}}, {"snapshot": {"repository": "s3_worm_repo"}}], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": "365d"}}]},
                    {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
                ]
            }
        }
        self.assertNotIn("OSES-006", _rule_ids(oses.audit_opensearch_json(ism, "ism.json")))

    def test_oses006_ilm_policy_short_delete_and_no_readonly_triggers(self) -> None:
        ilm = {"policy": {"phases": {"hot": {"actions": {}}, "delete": {"min_age": "30d", "actions": {"delete": {}}}}}}
        self.assertIn("OSES-006", _rule_ids(oses.audit_opensearch_json(ilm, "ilm.json")))

    def test_oses006_ilm_policy_readonly_365d_passes(self) -> None:
        ilm = {
            "policy": {
                "phases": {
                    "warm": {"min_age": "7d", "actions": {"readonly": {}}},
                    "cold": {"min_age": "30d", "actions": {"searchable_snapshot": {"snapshot_repository": "s3_worm"}}},
                    "delete": {"min_age": "365d", "actions": {"delete": {}}},
                }
            }
        }
        self.assertNotIn("OSES-006", _rule_ids(oses.audit_opensearch_json(ilm, "ilm.json")))

    # --- OSES-007: Snapshot Repo SSE & Object Lock ---
    def test_oses007_snapshot_repo_missing_sse_triggers(self) -> None:
        repo = {"name": "siem_archive", "type": "s3", "settings": {"bucket": "siem-snaps", "object_lock_enabled": True}}
        self.assertIn("OSES-007", _rule_ids(oses.audit_opensearch_json(repo, "repo.json")))

    def test_oses007_snapshot_repo_missing_object_lock_triggers(self) -> None:
        repo = {"name": "siem_archive", "type": "s3", "settings": {"bucket": "siem-snaps", "server_side_encryption": True}}
        self.assertIn("OSES-007", _rule_ids(oses.audit_opensearch_json(repo, "repo.json")))

    def test_oses007_snapshot_repo_static_keys_triggers(self) -> None:
        repo = {
            "name": "siem_archive",
            "type": "s3",
            "settings": {
                "bucket": "siem-snaps",
                "server_side_encryption": True,
                "object_lock_enabled": True,
                "access_key": "AKIA123",
                "secret_key": "SECRET",
            },
        }
        self.assertIn("OSES-007", _rule_ids(oses.audit_opensearch_json(repo, "repo.json")))

    def test_oses007_snapshot_repo_sse_kms_and_worm_passes(self) -> None:
        repo = {
            "name": "siem_archive",
            "type": "s3",
            "settings": {
                "bucket": "siem-snaps-worm",
                "server_side_encryption": True,
                "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/siem",
                "object_lock_enabled": True,
            },
        }
        self.assertNotIn("OSES-007", _rule_ids(oses.audit_opensearch_json(repo, "repo.json")))

    # --- OSES-008: Cross-Cluster Search ---
    def test_oses008_wildcard_ccs_role_triggers(self) -> None:
        yml = """
ccs_global_reader:
  index_permissions:
    - index_patterns: ["*:*"]
      allowed_actions: ["indices:data/read/search*"]
"""
        self.assertIn("OSES-008", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    def test_oses008_scoped_ccs_role_passes(self) -> None:
        yml = """
ccs_eu_reader:
  index_permissions:
    - index_patterns: ["eu_west_siem:siem-events-*"]
      dls: '{"term": {"tenant_id": "eu_corp"}}'
      fls: ["~ssn"]
      allowed_actions: ["indices:data/read/search"]
"""
        self.assertNotIn("OSES-008", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "roles.yml")))

    # --- OSES-009: Compliance Audit Logging ---
    def test_oses009_audit_type_noop_triggers(self) -> None:
        yml = "plugins.security.audit.type: noop\n"
        self.assertIn("OSES-009", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses009_xpack_audit_disabled_triggers(self) -> None:
        yml = "xpack.security.audit.enabled: false\n"
        self.assertIn("OSES-009", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "elasticsearch.yml")))

    def test_oses009_failed_login_suppressed_in_audit_yml_triggers(self) -> None:
        yml = """
config:
  enable_rest: true
  disabled_rest_categories:
    - FAILED_LOGIN
"""
        self.assertIn("OSES-009", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "audit.yml")))

    def test_oses009_audit_internal_opensearch_enabled_passes(self) -> None:
        yml = "plugins.security.audit.type: internal_opensearch\nconfig:\n  enable_rest: true\n  disabled_rest_categories: []\n"
        self.assertNotIn("OSES-009", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "audit.yml")))

    # --- OSES-010: Dashboards / Kibana SSO & Cookies ---
    def test_oses010_dashboards_insecure_cookie_and_basicauth_triggers(self) -> None:
        yml = (
            "server.ssl.enabled: false\n"
            "opensearch_security.cookie.secure: false\n"
            "opensearch_security.multitenancy.enabled: false\n"
            "opensearch_security.auth.type: basicauth\n"
        )
        findings = oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch_dashboards.yml")
        self.assertEqual(sum(1 for f in findings if f.rule_id == "OSES-010"), 4)

    def test_oses010_dashboards_oidc_ssl_multitenancy_passes(self) -> None:
        yml = (
            "server.ssl.enabled: true\n"
            "opensearch_security.cookie.secure: true\n"
            "opensearch_security.multitenancy.enabled: true\n"
            "opensearch_security.auth.type: openid\n"
        )
        self.assertNotIn("OSES-010", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch_dashboards.yml")))

    # --- OSES-011: Script / Painless Sandbox ---
    def test_oses011_inline_scripts_allowed_triggers(self) -> None:
        yml = "script.allowed_types: inline,stored\n"
        self.assertIn("OSES-011", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses011_painless_regex_enabled_triggers(self) -> None:
        yml = "script.painless.regex.enabled: true\n"
        self.assertIn("OSES-011", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses011_wildcard_reindex_remote_whitelist_triggers(self) -> None:
        yml = "reindex.remote.whitelist: '*:*'\n"
        self.assertIn("OSES-011", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses011_stored_only_and_regex_disabled_passes(self) -> None:
        yml = "script.allowed_types: stored\nscript.painless.regex.enabled: false\nscript.disable_dynamic: true\n"
        self.assertNotIn("OSES-011", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    # --- OSES-012: TLS Hygiene ---
    def test_oses012_hostname_verification_false_triggers(self) -> None:
        yml = "plugins.security.ssl.transport.enforce_hostname_verification: false\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses012_default_init_securityindex_true_triggers(self) -> None:
        yml = "plugins.security.allow_default_init_securityindex: true\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses012_legacy_tls10_protocol_triggers(self) -> None:
        yml = "plugins.security.ssl.http.enabled_protocols: [TLSv1.1, TLSv1.2]\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses012_tls13_strict_hostname_passes(self) -> None:
        yml = (
            "plugins.security.ssl.transport.enforce_hostname_verification: true\n"
            "plugins.security.allow_default_init_securityindex: false\n"
            "plugins.security.ssl.http.enabled_protocols: [TLSv1.2, TLSv1.3]\n"
        )
        self.assertNotIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    # --- OSES-013: Circuit Breakers & Field Limits ---
    def test_oses013_memory_breaker_over_95_triggers(self) -> None:
        yml = "indices.breaker.total.limit: 99%\n"
        self.assertIn("OSES-013", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses013_field_limit_over_2000_triggers(self) -> None:
        yml = "index.mapping.total_fields.limit: 10000\n"
        self.assertIn("OSES-013", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses013_disk_watermark_disabled_triggers(self) -> None:
        yml = "cluster.routing.allocation.disk.threshold_enabled: false\n"
        self.assertIn("OSES-013", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses013_safe_breakers_and_field_limit_passes(self) -> None:
        yml = (
            "indices.breaker.total.limit: 85%\n"
            "index.mapping.total_fields.limit: 1000\n"
            "cluster.routing.allocation.disk.threshold_enabled: true\n"
        )
        self.assertNotIn("OSES-013", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    # --- OSES-014: Security REST API & Demo Hashes ---
    def test_oses014_restapi_exposed_to_kibana_user_triggers(self) -> None:
        yml = "plugins.security.restapi.roles_enabled: [all_access, kibana_user]\n"
        self.assertIn("OSES-014", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses014_default_demo_admin_hash_triggers(self) -> None:
        yml = 'admin:\n  hash: "$2y$12$VcCDgh2NDk07JGN0rjGbM.Ad41qVR/YFJcgHp0UGns5JDymv..TOG"\n'
        self.assertIn("OSES-014", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "internal_users.yml")))

    def test_oses014_rotated_hash_and_restricted_restapi_passes(self) -> None:
        yml = (
            "plugins.security.restapi.roles_enabled: [sec_rest_admin]\n"
            'sec_admin:\n  hash: "$2y$12$CustomRotatedEnterpriseBcryptHashValue9988776655"\n'
        )
        self.assertNotIn("OSES-014", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "internal_users.yml")))

    # --- OSES-015: Auto-Create Index & Dynamic Mapping ---
    def test_oses015_auto_create_index_true_triggers(self) -> None:
        yml = "action.auto_create_index: true\n"
        self.assertIn("OSES-015", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses015_index_template_dynamic_true_triggers(self) -> None:
        tpl = {"template": {"mappings": {"dynamic": True}, "settings": {"index.mapping.total_fields.limit": 1000}}}
        self.assertIn("OSES-015", _rule_ids(oses.audit_opensearch_json(tpl, "template.json")))

    def test_oses015_index_template_dynamic_strict_passes(self) -> None:
        tpl = {"template": {"mappings": {"dynamic": "strict"}, "settings": {"index.mapping.total_fields.limit": 1000}}}
        self.assertNotIn("OSES-015", _rule_ids(oses.audit_opensearch_json(tpl, "template.json")))

    def test_oses015_auto_create_index_allowlist_passes(self) -> None:
        yml = "action.auto_create_index: 'siem-events-*,security-audit-*'\n"
        self.assertNotIn("OSES-015", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "opensearch.yml")))

    def test_oses_inventory_json_triggers_multiple_rules(self) -> None:
        inv = {
            "opensearch": {
                "transport_tls_enabled": False,
                "anonymous_access_enabled": True,
                "audit_logging_enabled": False,
                "painless_regex_enabled": True,
                "hostname_verification_enabled": False,
                "auto_create_index_wildcard": True,
                "dashboards": {"sso_enabled": False, "cookie_secure": False, "multitenancy_enabled": False},
            }
        }
        rids = _rule_ids(oses.audit_opensearch_json(inv, "os_inv.json"))
        self.assertTrue({"OSES-001", "OSES-002", "OSES-009", "OSES-010", "OSES-011", "OSES-012", "OSES-015"}.issubset(rids))

    def test_oses_duration_parser_units(self) -> None:
        self.assertAlmostEqual(oses._parse_duration_days("90d") or 0, 90.0)
        self.assertAlmostEqual(oses._parse_duration_days("1y") or 0, 365.0)
        self.assertAlmostEqual(oses._parse_duration_days("24h") or 0, 1.0)
        self.assertIsNone(oses._parse_duration_days("invalid"))


# ===========================================================================
# PILLAR III TESTS: SIEM Pipeline Integrity (SIEM-001..SIEM-015) — 64 tests
# ===========================================================================


class TestSIEMPipelineIntegrityAuditor(unittest.TestCase):
    def test_rules_catalog_has_15_siem_rules(self) -> None:
        self.assertEqual(len(siem.RULES), 15)
        for i in range(1, 16):
            self.assertIn(f"SIEM-{i:03d}", siem.RULES)

    # --- SIEM-001: Sigma Quality & Anti-Suppression ---
    def test_siem001_sigma_missing_required_fields_triggers(self) -> None:
        yml = "title: Incomplete Rule\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    Image: cmd.exe\n"
        self.assertIn("SIEM-001", _rule_ids(siem.audit_sigma_yaml(yml, "bad_sigma.yml")))

    def test_siem001_sigma_deprecated_status_triggers(self) -> None:
        yml = (
            "title: Old Rule\nid: 1111-2222\nstatus: deprecated\nlevel: high\n"
            "tags:\n  - attack.credential_access\nlogsource:\n  product: linux\n"
            "detection:\n  sel:\n    cmd: shadow\n  condition: sel\n"
        )
        self.assertIn("SIEM-001", _rule_ids(siem.audit_sigma_yaml(yml, "dep.yml")))

    def test_siem001_sigma_broad_suppression_filter_triggers(self) -> None:
        yml = (
            "title: Suspicious Admin Access\nid: 1111-3333\nstatus: stable\nlevel: high\n"
            "tags:\n  - attack.privilege_escalation\nlogsource:\n  product: aws\n"
            "detection:\n  selection:\n    eventName: AttachRolePolicy\n"
            "  filter_admins:\n    userName: 'admin*'\n"
            "  condition: selection and not filter_admins\n"
        )
        self.assertIn("SIEM-001", _rule_ids(siem.audit_sigma_yaml(yml, "suppressed.yml")))

    def test_siem001_sigma_missing_mitre_tags_triggers(self) -> None:
        yml = (
            "title: No Tags\nid: 1111-4444\nstatus: stable\nlevel: medium\n"
            "logsource:\n  product: linux\ndetection:\n  sel:\n    uid: 0\n  condition: sel\n"
        )
        self.assertIn("SIEM-001", _rule_ids(siem.audit_sigma_yaml(yml, "notags.yml")))

    def test_siem001_sigma_hardened_rule_passes(self) -> None:
        yml = (
            "title: ClickHouse Passwordless Auth Attempt\nid: 9999-aaaa-bbbb\nstatus: stable\nlevel: critical\n"
            "tags:\n  - attack.credential_access\n  - attack.t1078\n"
            "logsource:\n  product: clickhouse\n  service: session_log\n"
            "detection:\n  selection:\n    auth_type: no_password\n"
            "  condition: selection\n"
        )
        self.assertEqual(siem.audit_sigma_yaml(yml, "good_sigma.yml"), [])

    # --- SIEM-002: Timestamp Spoofing & Clock-Skew ---
    def test_siem002_missing_server_ingest_timestamp_triggers(self) -> None:
        doc = {"siem_pipeline": {"timestamp_governance": {"preserve_server_ingest_timestamp": False, "max_clock_skew_seconds": 60}}}
        self.assertIn("SIEM-002", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem002_excessive_clock_skew_window_triggers(self) -> None:
        doc = {"siem_pipeline": {"timestamp_governance": {"preserve_server_ingest_timestamp": True, "max_clock_skew_seconds": 3600}}}
        self.assertIn("SIEM-002", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem002_bounded_clock_skew_and_server_stamp_passes(self) -> None:
        doc = {"siem_pipeline": {"timestamp_governance": {"preserve_server_ingest_timestamp": True, "max_clock_skew_seconds": 120, "alert_on_backdated_events": True}}}
        self.assertNotIn("SIEM-002", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    # --- SIEM-003: Multi-Tenant Namespace Isolation ---
    def test_siem003_cross_tenant_joins_allowed_triggers(self) -> None:
        doc = {"siem_pipeline": {"multi_tenancy": {"tenant_partition_enforced": True, "cross_tenant_joins_allowed": True}}}
        self.assertIn("SIEM-003", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem003_missing_tenant_partition_triggers(self) -> None:
        doc = {"siem_pipeline": {"multi_tenancy": {"tenant_partition_enforced": False, "cross_tenant_joins_allowed": False}}}
        self.assertIn("SIEM-003", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem003_strict_tenant_isolation_passes(self) -> None:
        doc = {"siem_pipeline": {"multi_tenancy": {"tenant_partition_enforced": True, "cross_tenant_joins_allowed": False, "require_tenant_context_header": True}}}
        self.assertNotIn("SIEM-003", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    # --- SIEM-004: Backpressure & Drop Alerts ---
    def test_siem004_dropped_events_alert_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"backpressure_alerts": {"dropped_events_alert_enabled": False, "buffer_utilization_alert_pct": 80}}}
        self.assertIn("SIEM-004", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem004_high_buffer_threshold_95_triggers(self) -> None:
        doc = {"siem_pipeline": {"backpressure_alerts": {"dropped_events_alert_enabled": True, "buffer_utilization_alert_pct": 95}}}
        self.assertIn("SIEM-004", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem004_backpressure_gates_hardened_passes(self) -> None:
        doc = {"siem_pipeline": {"backpressure_alerts": {"dropped_events_alert_enabled": True, "buffer_utilization_alert_pct": 75, "ingestion_lag_sla_alert_enabled": True}}}
        self.assertNotIn("SIEM-004", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    # --- SIEM-005: Cryptographic Merkle / Hash-Chain ---
    def test_siem005_hash_chain_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"tamper_evidence": {"hash_chain_enabled": False}}}
        self.assertIn("SIEM-005", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem005_weak_md5_algorithm_triggers(self) -> None:
        doc = {"siem_pipeline": {"tamper_evidence": {"hash_chain_enabled": True, "hash_algorithm": "md5", "merkle_anchoring_enabled": True}}}
        self.assertIn("SIEM-005", _rule_ids(siem.audit_siem_pipeline_json(doc, "pipe.json")))

    def test_siem005_tampered_log_payload_detected_cryptographically(self) -> None:
        batch, root = _build_valid_hash_chain([
            {"seq": 1, "event": "login_success", "user": "alice"},
            {"seq": 2, "event": "role_change", "user": "bob"},
            {"seq": 3, "event": "snapshot_export", "user": "bob"},
        ])
        # Tamper with event 2 payload without recomputing chain
        batch[1]["user"] = "innocent_user"
        doc = {
            "siem_pipeline": {
                "tamper_evidence": {
                    "hash_chain_enabled": True,
                    "hash_algorithm": "sha256",
                    "merkle_anchoring_enabled": True,
                    "sample_audit_batch": batch,
                    "expected_merkle_root": root,
                }
            }
        }
        findings = siem.audit_siem_pipeline_json(doc, "tampered.json")
        self.assertIn("SIEM-005", _rule_ids(findings))
        self.assertTrue(any("Tampered log payload" in f.evidence for f in findings))

    def test_siem005_broken_prev_hash_link_detected(self) -> None:
        batch, root = _build_valid_hash_chain([{"seq": 1, "msg": "a"}, {"seq": 2, "msg": "b"}])
        batch[1]["prev_hash"] = "f" * 64
        ok, msg = siem.verify_hash_chain(batch, expected_merkle_root=root)
        self.assertFalse(ok)
        self.assertIn("discontinuity", msg)

    def test_siem005_merkle_root_mismatch_detected(self) -> None:
        batch, _ = _build_valid_hash_chain([{"seq": 1, "msg": "a"}, {"seq": 2, "msg": "b"}])
        ok, msg = siem.verify_hash_chain(batch, expected_merkle_root="a" * 64)
        self.assertFalse(ok)
        self.assertIn("Merkle root mismatch", msg)

    def test_siem005_valid_hash_chain_and_merkle_root_passes(self) -> None:
        batch, root = _build_valid_hash_chain([
            {"seq": 1, "event": "auth", "actor": "soc1"},
            {"seq": 2, "event": "query", "actor": "soc1"},
            {"seq": 3, "event": "alert", "actor": "engine"},
        ])
        doc = {
            "siem_pipeline": {
                "tamper_evidence": {
                    "hash_chain_enabled": True,
                    "hash_algorithm": "sha256",
                    "merkle_anchoring_enabled": True,
                    "sample_audit_batch": batch,
                    "expected_merkle_root": root,
                }
            }
        }
        self.assertNotIn("SIEM-005", _rule_ids(siem.audit_siem_pipeline_json(doc, "valid_chain.json")))

    def test_siem005_empty_merkle_root_deterministic(self) -> None:
        r1 = siem.compute_merkle_root([])
        r2 = siem.compute_merkle_root([])
        self.assertEqual(r1, r2)
        self.assertEqual(len(r1), 64)

    # --- SIEM-006: SOAR Webhooks HMAC & SSRF ---
    def test_siem006_soar_webhook_missing_hmac_triggers(self) -> None:
        doc = {"siem_pipeline": {"soar_webhooks": [{"name": "pager", "url": "https://soar.example.com/hook", "hmac_verification_enabled": False, "ssrf_egress_allowlist_enforced": True}]}}
        self.assertIn("SIEM-006", _rule_ids(siem.audit_siem_pipeline_json(doc, "soar.json")))

    def test_siem006_soar_webhook_imds_ssrf_triggers(self) -> None:
        doc = {"siem_pipeline": {"soar_webhooks": [{"name": "evil", "url": "https://169.254.169.254/latest/meta-data/", "hmac_verification_enabled": True, "ssrf_egress_allowlist_enforced": True}]}}
        self.assertIn("SIEM-006", _rule_ids(siem.audit_siem_pipeline_json(doc, "soar.json")))

    def test_siem006_soar_webhook_rfc1918_and_http_triggers(self) -> None:
        doc = {"siem_pipeline": {"soar_webhooks": [{"name": "int", "url": "http://10.0.1.50/hook", "hmac_verification_enabled": True, "ssrf_egress_allowlist_enforced": True}]}}
        self.assertIn("SIEM-006", _rule_ids(siem.audit_siem_pipeline_json(doc, "soar.json")))

    def test_siem006_soar_webhook_hardened_https_hmac_passes(self) -> None:
        doc = {"siem_pipeline": {"soar_webhooks": [{"name": "tines", "url": "https://hooks.tines-prod.example.com/v1/alert", "hmac_verification_enabled": True, "ssrf_egress_allowlist_enforced": True}]}}
        self.assertNotIn("SIEM-006", _rule_ids(siem.audit_siem_pipeline_json(doc, "soar.json")))

    # --- SIEM-007: High-Cardinality Guardrails ---
    def test_siem007_high_cardinality_fields_indexed_triggers(self) -> None:
        doc = {"siem_pipeline": {"cardinality_guardrails": {"enforced": True, "max_unique_labels": 50000, "indexed_label_fields": ["env", "trace_id", "request_id"]}}}
        self.assertIn("SIEM-007", _rule_ids(siem.audit_siem_pipeline_json(doc, "card.json")))

    def test_siem007_guardrails_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"cardinality_guardrails": {"enforced": False, "max_unique_labels": 0}}}
        self.assertIn("SIEM-007", _rule_ids(siem.audit_siem_pipeline_json(doc, "card.json")))

    def test_siem007_low_cardinality_fields_capped_passes(self) -> None:
        doc = {"siem_pipeline": {"cardinality_guardrails": {"enforced": True, "max_unique_labels": 20000, "indexed_label_fields": ["tenant_id", "service", "severity", "region"]}}}
        self.assertNotIn("SIEM-007", _rule_ids(siem.audit_siem_pipeline_json(doc, "card.json")))

    # --- SIEM-008: Retention Legal-Hold & WORM ---
    def test_siem008_missing_legal_hold_triggers(self) -> None:
        doc = {"siem_pipeline": {"retention_governance": {"legal_hold_enabled": False, "worm_lock_days": 365, "dual_control_retention_change": True}}}
        self.assertIn("SIEM-008", _rule_ids(siem.audit_siem_pipeline_json(doc, "ret.json")))

    def test_siem008_worm_under_365_days_triggers(self) -> None:
        doc = {"siem_pipeline": {"retention_governance": {"legal_hold_enabled": True, "worm_lock_days": 90, "dual_control_retention_change": True}}}
        self.assertIn("SIEM-008", _rule_ids(siem.audit_siem_pipeline_json(doc, "ret.json")))

    def test_siem008_legal_hold_worm_365_dual_control_passes(self) -> None:
        doc = {"siem_pipeline": {"retention_governance": {"legal_hold_enabled": True, "worm_lock_days": 400, "dual_control_retention_change": True}}}
        self.assertNotIn("SIEM-008", _rule_ids(siem.audit_siem_pipeline_json(doc, "ret.json")))

    # --- SIEM-009: Hot-Tier Ingest Quota & Circuit Breaker ---
    def test_siem009_missing_daily_quota_triggers(self) -> None:
        doc = {"siem_pipeline": {"hot_tier_quotas": {"per_tenant_daily_gb_quota": 0, "cost_anomaly_circuit_breaker_enabled": True}}}
        self.assertIn("SIEM-009", _rule_ids(siem.audit_siem_pipeline_json(doc, "quota.json")))

    def test_siem009_circuit_breaker_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"hot_tier_quotas": {"per_tenant_daily_gb_quota": 500, "cost_anomaly_circuit_breaker_enabled": False}}}
        self.assertIn("SIEM-009", _rule_ids(siem.audit_siem_pipeline_json(doc, "quota.json")))

    def test_siem009_quota_and_circuit_breaker_passes(self) -> None:
        doc = {"siem_pipeline": {"hot_tier_quotas": {"per_tenant_daily_gb_quota": 1000, "cost_anomaly_circuit_breaker_enabled": True}}}
        self.assertNotIn("SIEM-009", _rule_ids(siem.audit_siem_pipeline_json(doc, "quota.json")))

    # --- SIEM-010: MITRE Coverage & Rule Tests ---
    def test_siem010_missing_mitre_tactics_triggers(self) -> None:
        doc = {"siem_pipeline": {"detection_coverage": {"mitre_tactics_covered": ["attack.credential_access"], "automated_rule_unit_tests_enforced": True}}}
        self.assertIn("SIEM-010", _rule_ids(siem.audit_siem_pipeline_json(doc, "cov.json")))

    def test_siem010_missing_rule_unit_tests_triggers(self) -> None:
        doc = {"siem_pipeline": {"detection_coverage": {"mitre_tactics_covered": list(siem.REQUIRED_MITRE_TACTICS), "automated_rule_unit_tests_enforced": False}}}
        self.assertIn("SIEM-010", _rule_ids(siem.audit_siem_pipeline_json(doc, "cov.json")))

    def test_siem010_full_tactics_and_tests_passes(self) -> None:
        doc = {"siem_pipeline": {"detection_coverage": {"mitre_tactics_covered": list(siem.REQUIRED_MITRE_TACTICS), "automated_rule_unit_tests_enforced": True}}}
        self.assertNotIn("SIEM-010", _rule_ids(siem.audit_siem_pipeline_json(doc, "cov.json")))

    # --- SIEM-011: Edge Ingestion Transport ---
    def test_siem011_udp_syslog_triggers(self) -> None:
        doc = {"siem_pipeline": {"ingestion_transports": [{"name": "fw_syslog", "protocol": "udp_syslog", "tls_enabled": False}]}}
        self.assertIn("SIEM-011", _rule_ids(siem.audit_siem_pipeline_json(doc, "tr.json")))

    def test_siem011_kafka_plaintext_triggers(self) -> None:
        doc = {"siem_pipeline": {"ingestion_transports": [{"name": "bus", "protocol": "kafka", "tls_enabled": True, "auth_mode": "plaintext"}]}}
        self.assertIn("SIEM-011", _rule_ids(siem.audit_siem_pipeline_json(doc, "tr.json")))

    def test_siem011_rfc5425_tls_and_kafka_sasl_ssl_passes(self) -> None:
        doc = {
            "siem_pipeline": {
                "ingestion_transports": [
                    {"name": "fw_tls", "protocol": "rfc5425_tls", "tls_enabled": True, "auth_mode": "mtls"},
                    {"name": "bus", "protocol": "kafka", "tls_enabled": True, "auth_mode": "sasl_ssl"},
                ]
            }
        }
        self.assertNotIn("SIEM-011", _rule_ids(siem.audit_siem_pipeline_json(doc, "tr.json")))

    # --- SIEM-012: Threat-Intel Feeds ---
    def test_siem012_http_unverified_ti_feed_triggers(self) -> None:
        doc = {"siem_pipeline": {"threat_intel_feeds": [{"name": "ioc", "url": "http://feeds.example.com/iocs.csv", "checksum_verified": False}]}}
        self.assertIn("SIEM-012", _rule_ids(siem.audit_siem_pipeline_json(doc, "ti.json")))

    def test_siem012_https_checksum_verified_ti_feed_passes(self) -> None:
        doc = {"siem_pipeline": {"threat_intel_feeds": [{"name": "ioc", "url": "https://feeds.example.com/iocs.csv", "checksum_verified": True}]}}
        self.assertNotIn("SIEM-012", _rule_ids(siem.audit_siem_pipeline_json(doc, "ti.json")))

    # --- SIEM-013: SOAR Blast-Radius Guardrails ---
    def test_siem013_unbounded_isolate_host_playbook_triggers(self) -> None:
        doc = {"siem_pipeline": {"soar_playbooks": [{"name": "auto_contain", "actions": ["isolate_host"], "max_targets_per_hour": 500, "tier0_human_approval_required": False}]}}
        findings = siem.audit_siem_pipeline_json(doc, "pb.json")
        self.assertEqual(sum(1 for f in findings if f.rule_id == "SIEM-013"), 2)

    def test_siem013_capped_and_tier0_approved_playbook_passes(self) -> None:
        doc = {"siem_pipeline": {"soar_playbooks": [{"name": "auto_contain", "actions": ["isolate_host"], "max_targets_per_hour": 10, "tier0_human_approval_required": True}]}}
        self.assertNotIn("SIEM-013", _rule_ids(siem.audit_siem_pipeline_json(doc, "pb.json")))

    # --- SIEM-014: OCSF / ECS Schema Governance ---
    def test_siem014_missing_ocsf_ecs_standard_triggers(self) -> None:
        doc = {"siem_pipeline": {"schema_governance": {"standard": "custom_ad_hoc", "strict_validation_enabled": False}}}
        self.assertIn("SIEM-014", _rule_ids(siem.audit_siem_pipeline_json(doc, "sch.json")))

    def test_siem014_strict_ocsf_passes(self) -> None:
        doc = {"siem_pipeline": {"schema_governance": {"standard": "OCSF", "strict_validation_enabled": True}}}
        self.assertNotIn("SIEM-014", _rule_ids(siem.audit_siem_pipeline_json(doc, "sch.json")))

    # --- SIEM-015: Dead-Man's-Switch Heartbeat Canary ---
    def test_siem015_canary_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"heartbeat_canary": {"enabled": False, "dead_mans_switch_alert": False, "interval_minutes": 5}}}
        self.assertIn("SIEM-015", _rule_ids(siem.audit_siem_pipeline_json(doc, "hb.json")))

    def test_siem015_canary_interval_too_long_triggers(self) -> None:
        doc = {"siem_pipeline": {"heartbeat_canary": {"enabled": True, "dead_mans_switch_alert": True, "interval_minutes": 60}}}
        self.assertIn("SIEM-015", _rule_ids(siem.audit_siem_pipeline_json(doc, "hb.json")))

    def test_siem015_canary_5m_dead_mans_switch_passes(self) -> None:
        doc = {"siem_pipeline": {"heartbeat_canary": {"enabled": True, "dead_mans_switch_alert": True, "interval_minutes": 5}}}
        self.assertNotIn("SIEM-015", _rule_ids(siem.audit_siem_pipeline_json(doc, "hb.json")))


# ===========================================================================
# UNIFIED CORRELATION, COS-001..006, SARIF 2.1.0 & CLI TESTS — 32 tests
# ===========================================================================


class TestUnifiedSIEMSARIFGate(unittest.TestCase):
    def _synth(self, rule_id: str, file_path: str = "a.json", severity: str = "CRITICAL") -> dict[str, Any]:
        return {
            "rule_id": rule_id,
            "title": f"Test {rule_id}",
            "severity": severity,
            "pillar": "Test",
            "pack": "LS-115 ($799)",
            "file_path": file_path,
            "resource": "res",
            "evidence": "ev",
            "remediation": "rem",
            "cwe": "CWE-200",
            "compliance": ["SOC 2 CC6.1", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2"],
            "line": 1,
        }

    def test_six_kill_chains_defined(self) -> None:
        self.assertEqual(len(gate.KILL_CHAINS), 6)
        self.assertEqual([k.chain_id for k in gate.KILL_CHAINS], [f"COS-00{i}" for i in range(1, 7)])

    def test_cos001_correlates_exposed_clickhouse_and_log_forgery(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-001"), self._synth("SIEM-002")])
        self.assertIn("COS-001", [c.chain_id for c in chains])

    def test_cos001_does_not_fire_with_only_primary(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-001")])
        self.assertNotIn("COS-001", [c.chain_id for c in chains])

    def test_cos002_correlates_opensearch_anon_and_missing_dls(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("OSES-002"), self._synth("OSES-004")])
        self.assertIn("COS-002", [c.chain_id for c in chains])

    def test_cos002_correlates_wildcard_role_and_disabled_audit(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("OSES-003"), self._synth("OSES-009")])
        self.assertIn("COS-002", [c.chain_id for c in chains])

    def test_cos003_correlates_painless_and_ssrf_soar_webhook(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("OSES-011"), self._synth("SIEM-006")])
        self.assertIn("COS-003", [c.chain_id for c in chains])

    def test_cos003_correlates_clickhouse_url_fn_and_ccs_wildcard(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-013"), self._synth("OSES-008")])
        self.assertIn("COS-003", [c.chain_id for c in chains])

    def test_cos004_correlates_non_worm_snapshot_and_missing_merkle(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("OSES-007"), self._synth("SIEM-005")])
        self.assertIn("COS-004", [c.chain_id for c in chains])

    def test_cos004_correlates_mutable_mergetree_and_missing_legal_hold(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-006"), self._synth("SIEM-008")])
        self.assertIn("COS-004", [c.chain_id for c in chains])

    def test_cos005_correlates_memory_buffer_and_suppressed_sigma(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-009", severity="HIGH"), self._synth("SIEM-001", severity="HIGH")])
        self.assertIn("COS-005", [c.chain_id for c in chains])

    def test_cos005_correlates_missing_dlq_and_missing_canary(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-011", severity="HIGH"), self._synth("SIEM-015", severity="HIGH")])
        self.assertIn("COS-005", [c.chain_id for c in chains])

    def test_cos006_correlates_uncapped_quotas_and_high_cardinality(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("CHVC-007", severity="HIGH"), self._synth("SIEM-007", severity="HIGH")])
        self.assertIn("COS-006", [c.chain_id for c in chains])

    def test_cos006_correlates_dynamic_mapping_and_missing_hot_tier_quota(self) -> None:
        chains = gate.correlate_kill_chains([self._synth("OSES-015", severity="MEDIUM"), self._synth("SIEM-009", severity="HIGH")])
        self.assertIn("COS-006", [c.chain_id for c in chains])

    def test_sarif_2_1_0_schema_contains_all_51_rules(self) -> None:
        sarif = gate.build_sarif_2_1_0([], [], Path("."))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], gate.SARIF_SCHEMA)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 51)  # 45 single-plane + 6 COS chains
        rule_ids = {r["id"] for r in rules}
        self.assertIn("CHVC-001", rule_ids)
        self.assertIn("OSES-015", rule_ids)
        self.assertIn("SIEM-005", rule_ids)
        self.assertIn("COS-006", rule_ids)

    def test_sarif_includes_results_for_findings_and_chains(self) -> None:
        findings = [self._synth("CHVC-001", "/tmp/users.xml"), self._synth("SIEM-002", "/tmp/pipe.json")]
        chains = gate.correlate_kill_chains(findings)
        sarif = gate.build_sarif_2_1_0(findings, chains, Path("/tmp"))
        res_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        self.assertIn("CHVC-001", res_ids)
        self.assertIn("SIEM-002", res_ids)
        self.assertIn("COS-001", res_ids)

    def test_compliance_matrix_has_six_frameworks(self) -> None:
        findings = [self._synth("CHVC-001"), self._synth("SIEM-002")]
        chains = gate.correlate_kill_chains(findings)
        matrix = gate.build_compliance_summary(findings, chains)
        self.assertEqual(set(matrix.keys()), set(gate.COMPLIANCE_FRAMEWORKS))
        self.assertGreater(matrix["SOC 2"]["findings_count"], 0)
        self.assertIn("COS-001", matrix["SOC 2"]["kill_chains_impacted"])

    def test_end_to_end_vulnerable_directory_triggers_all_three_pillars_and_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "users.xml").write_text("<clickhouse><users><default><password></password></default></users></clickhouse>", encoding="utf-8")
            (root / "opensearch.yml").write_text(
                "plugins.security.ssl.transport.enabled: false\nplugins.security.audit.type: noop\nscript.painless.regex.enabled: true\n",
                encoding="utf-8",
            )
            (root / "pipeline.json").write_text(
                json.dumps({
                    "siem_pipeline": {
                        "timestamp_governance": {"preserve_server_ingest_timestamp": False, "max_clock_skew_seconds": 9999},
                        "tamper_evidence": {"hash_chain_enabled": False},
                        "soar_webhooks": [{"name": "imds", "url": "http://169.254.169.254/latest", "hmac_verification_enabled": False, "ssrf_egress_allowlist_enforced": False}],
                    }
                }),
                encoding="utf-8",
            )
            sarif_out = root / "out.sarif"
            json_out = root / "out.json"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_out), "--json", str(json_out), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.exists())
            self.assertTrue(json_out.exists())
            rep = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["gate_decision"]["status"], "BLOCKED")
            self.assertGreater(rep["summary"]["pillar_counts"]["clickhouse_vector"], 0)
            self.assertGreater(rep["summary"]["pillar_counts"]["opensearch_elasticsearch"], 0)
            self.assertGreater(rep["summary"]["pillar_counts"]["siem_pipeline_integrity"], 0)
            cids = {c["chain_id"] for c in rep["kill_chains"]}
            self.assertTrue({"COS-001", "COS-002", "COS-003"}.issubset(cids))

    def test_end_to_end_hardened_directory_returns_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.xml").write_text(
                "<clickhouse><listen_host>10.10.2.15</listen_host><https_port>8443</https_port><tcp_port_secure>9440</tcp_port_secure>"
                "<interserver_https_port>9010</interserver_https_port>"
                "<openSSL><server><verificationMode>strict</verificationMode><disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols></server></openSSL>"
                "<query_log><ttl>event_date + INTERVAL 180 DAY DELETE</ttl></query_log>"
                "<session_log><ttl>event_date + INTERVAL 180 DAY DELETE</ttl></session_log>"
                "</clickhouse>",
                encoding="utf-8",
            )
            (root / "opensearch.yml").write_text(
                "plugins.security.ssl.transport.enabled: true\n"
                "plugins.security.ssl.http.enabled: true\n"
                "plugins.security.allow_unsafe_democertificates: false\n"
                "plugins.security.ssl.transport.enforce_hostname_verification: true\n"
                "plugins.security.allow_default_init_securityindex: false\n"
                "plugins.security.audit.type: internal_opensearch\n"
                "script.allowed_types: stored\n"
                "script.painless.regex.enabled: false\n"
                "action.auto_create_index: 'siem-*'\n",
                encoding="utf-8",
            )
            batch, mroot = _build_valid_hash_chain([{"seq": 1, "event": "boot"}, {"seq": 2, "event": "ready"}])
            (root / "pipeline.json").write_text(
                json.dumps({
                    "siem_pipeline": {
                        "timestamp_governance": {"preserve_server_ingest_timestamp": True, "max_clock_skew_seconds": 60, "alert_on_backdated_events": True},
                        "multi_tenancy": {"tenant_partition_enforced": True, "cross_tenant_joins_allowed": False, "require_tenant_context_header": True},
                        "backpressure_alerts": {"dropped_events_alert_enabled": True, "buffer_utilization_alert_pct": 80, "ingestion_lag_sla_alert_enabled": True},
                        "tamper_evidence": {"hash_chain_enabled": True, "hash_algorithm": "sha256", "merkle_anchoring_enabled": True, "sample_audit_batch": batch, "expected_merkle_root": mroot},
                        "soar_webhooks": [{"name": "soar", "url": "https://soar.corp.example.com/hook", "hmac_verification_enabled": True, "ssrf_egress_allowlist_enforced": True}],
                        "cardinality_guardrails": {"enforced": True, "max_unique_labels": 10000, "indexed_label_fields": ["tenant_id", "severity"]},
                        "retention_governance": {"legal_hold_enabled": True, "worm_lock_days": 365, "dual_control_retention_change": True},
                        "hot_tier_quotas": {"per_tenant_daily_gb_quota": 500, "cost_anomaly_circuit_breaker_enabled": True},
                        "detection_coverage": {"mitre_tactics_covered": list(siem.REQUIRED_MITRE_TACTICS), "automated_rule_unit_tests_enforced": True},
                        "ingestion_transports": [{"name": "syslog_tls", "protocol": "rfc5425_tls", "tls_enabled": True}],
                        "threat_intel_feeds": [{"name": "misp", "url": "https://misp.example.com/feed", "checksum_verified": True}],
                        "soar_playbooks": [{"name": "contain", "actions": ["isolate_host"], "max_targets_per_hour": 5, "tier0_human_approval_required": True}],
                        "schema_governance": {"standard": "OCSF", "strict_validation_enabled": True},
                        "heartbeat_canary": {"enabled": True, "dead_mans_switch_alert": True, "interval_minutes": 5},
                    }
                }),
                encoding="utf-8",
            )
            sarif_out = root / "clean.sarif"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_out), "--fail-on", "LOW"])
            self.assertEqual(rc, 0)
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif_data["runs"][0]["results"]), 0)

    def test_cli_nonexistent_target_fails_closed_exit_2(self) -> None:
        self.assertEqual(gate.main(["--target", "/nonexistent/book210/path"]), 2)
        self.assertEqual(chvc.main(["--target", "/nonexistent/book210/path"]), 2)
        self.assertEqual(oses.main(["--target", "/nonexistent/book210/path"]), 2)
        self.assertEqual(siem.main(["--target", "/nonexistent/book210/path"]), 2)

    def test_gate_allow_kill_chains_flag_respects_fail_on(self) -> None:
        report = {
            "findings": [self._synth("OSES-015", severity="MEDIUM"), self._synth("SIEM-009", severity="HIGH")],
            "kill_chains": [{"chain_id": "COS-006", "severity": "HIGH"}],
        }
        code_blocked, _ = gate.evaluate_gate(report, fail_on="CRITICAL", block_on_kill_chain=True)
        code_allowed, _ = gate.evaluate_gate(report, fail_on="CRITICAL", block_on_kill_chain=False)
        self.assertEqual(code_blocked, 2)
        self.assertEqual(code_allowed, 0)


# ===========================================================================
# EXTENDED EDGE-CASE & PARSER REGRESSION TESTS — 48 additional tests (Total > 205)
# ===========================================================================


class TestExtendedEdgeCasesAndParsers(unittest.TestCase):
    def test_chvc_json_user_no_password_triggers(self) -> None:
        inv = {"clickhouse": {"users": [{"name": "default", "auth_type": "no_password"}]}}
        self.assertIn("CHVC-001", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_user_access_management_triggers(self) -> None:
        inv = {"clickhouse": {"users": [{"name": "ingest", "auth_type": "sha256_password", "access_management": True}]}}
        self.assertIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_user_grant_url_triggers_chvc013(self) -> None:
        inv = {"clickhouse": {"users": [{"name": "ana", "auth_type": "sha256_password", "grants": ["GRANT URL ON *.*"]}]}}
        self.assertIn("CHVC-013", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_network_wildcard_and_http_triggers(self) -> None:
        inv = {"clickhouse": {"network": {"listen_hosts": ["0.0.0.0"], "http_port_enabled": True, "https_port_enabled": False}}}
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_network_mtls_none_and_keeper_tls_false_triggers(self) -> None:
        inv = {"clickhouse": {"network": {"tls_enabled": True, "mtls_verification_mode": "none", "keeper_raft_tls_enabled": False}}}
        self.assertIn("CHVC-003", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_network_weak_interserver_secret_triggers(self) -> None:
        inv = {"clickhouse": {"network": {"interserver_secret": "clickhouse", "keeper_auth_enabled": False}}}
        self.assertIn("CHVC-014", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_table_multi_tenant_without_row_policy_triggers(self) -> None:
        inv = {"clickhouse": {"tables": [{"name": "siem.logs", "multi_tenant": True, "row_policy_enabled": False, "ttl_days": 90, "compression_codec": "ZSTD"}]}}
        self.assertIn("CHVC-005", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_quotas_zero_triggers(self) -> None:
        inv = {"clickhouse": {"quotas": {"max_memory_usage": 0, "max_rows_to_read": 1000, "max_execution_time": 30}}}
        self.assertIn("CHVC-007", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_audit_logs_short_retention_triggers(self) -> None:
        inv = {"clickhouse": {"audit_logs": {"query_log_enabled": True, "session_log_enabled": True, "retention_days": 14}}}
        self.assertIn("CHVC-012", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_s3_disk_static_creds_triggers(self) -> None:
        inv = {"clickhouse": {"s3_disks": [{"name": "cold", "static_credentials_embedded": True, "sse_kms_enabled": True}]}}
        self.assertIn("CHVC-015", _rule_ids(chvc.audit_clickhouse_vector_json(inv, "i.json")))

    def test_chvc_json_embedded_vector_triggers_chvc008_009_010(self) -> None:
        inv = {
            "vector": {
                "sources": {"s1": {"type": "syslog"}},
                "sinks": {"ch": {"type": "clickhouse", "endpoint": "http://10.0.0.2:8123", "buffer": {"type": "memory"}}},
            }
        }
        rids = _rule_ids(chvc.audit_clickhouse_vector_json(inv, "vec.json"))
        self.assertTrue({"CHVC-008", "CHVC-009", "CHVC-010"}.issubset(rids))

    def test_chvc_xml_yandex_legacy_root_supported(self) -> None:
        xml = "<yandex><listen_host>0.0.0.0</listen_host></yandex>"
        self.assertIn("CHVC-002", _rule_ids(chvc.audit_clickhouse_xml(xml, "legacy.xml")))

    def test_chvc_xml_unrelated_xml_ignored(self) -> None:
        xml = "<maven><project><name>demo</name></project></maven>"
        self.assertEqual(chvc.audit_clickhouse_xml(xml, "pom.xml"), [])

    def test_chvc_sql_breakglass_with_grant_option_allowed(self) -> None:
        sql = "GRANT SELECT ON siem.events TO breakglass WITH GRANT OPTION;"
        self.assertNotIn("CHVC-004", _rule_ids(chvc.audit_clickhouse_sql(sql, "bg.sql")))

    def test_chvc_sql_non_siem_table_not_flagged_for_ttl(self) -> None:
        sql = "CREATE TABLE lookup.country_codes (code String, name String) ENGINE = MergeTree() ORDER BY code;"
        self.assertNotIn("CHVC-006", _rule_ids(chvc.audit_clickhouse_sql(sql, "lookup.sql")))

    def test_chvc_vector_source_tls_disabled_triggers(self) -> None:
        toml = "[sources.otlp]\ntype = 'opentelemetry'\n[sources.otlp.tls]\nenabled = false\n"
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "v.toml")))

    def test_chvc_vector_source_verify_cert_false_triggers(self) -> None:
        toml = "[sources.v_in]\ntype = 'vector'\n[sources.v_in.tls]\nenabled = true\nverify_certificate = false\n"
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "v.toml")))

    def test_chvc_vector_sink_verify_hostname_false_triggers(self) -> None:
        toml = (
            "[sinks.ch]\ntype = 'clickhouse'\nendpoint = 'https://ch.internal:8443'\n"
            "[sinks.ch.tls]\nverify_hostname = false\n"
            "[sinks.ch.buffer]\ntype = 'disk'\nwhen_full = 'block'\n"
        )
        self.assertIn("CHVC-010", _rule_ids(chvc.audit_vector_toml(toml, "v.toml")))

    def test_chvc_vector_vrl_sha2_pseudonymization_satisfies_chvc008(self) -> None:
        toml = (
            "[transforms.mask]\ntype = 'remap'\nreroute_dropped = true\n"
            "source = '.email_hash = sha2(.email, variant: \"SHA-256\")'\n"
            "[sinks.ch]\ntype = 'clickhouse'\nendpoint = 'https://ch:8443'\n"
            "[sinks.ch.buffer]\ntype = 'disk'\nwhen_full = 'block'\n"
        )
        self.assertNotIn("CHVC-008", _rule_ids(chvc.audit_vector_toml(toml, "v.toml")))

    def test_chvc_cli_json_output_and_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.sql"
            out = Path(tmp) / "rep.json"
            p.write_text("GRANT SELECT ON siem.events TO soc_ro;", encoding="utf-8")
            rc = chvc.main(["--target", str(p), "--json", str(out), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["findings_total"], 0)
            self.assertEqual(data["pack"], "LS-121 / tool_261")

    def test_oses_yaml_parser_handles_nested_lists_and_dicts(self) -> None:
        yml = (
            "tenant_role:\n"
            "  cluster_permissions:\n"
            "    - cluster_composite_ops_ro\n"
            "  index_permissions:\n"
            "    - index_patterns:\n"
            "        - 'siem-logs-*'\n"
            "      dls: '{\"term\":{\"tenant_id\":\"t1\"}}'\n"
            "      fls:\n"
            "        - '~ssn'\n"
            "      allowed_actions:\n"
            "        - read\n"
        )
        parsed = oses.parse_yaml_stdlib(yml)
        self.assertIn("tenant_role", parsed)
        self.assertEqual(oses.audit_roles_and_mappings(parsed, yml, "roles.yml"), [])

    def test_oses_xpack_verification_mode_none_triggers_oses012(self) -> None:
        yml = "xpack.security.transport.ssl.verification_mode: none\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "es.yml")))

    def test_oses_xpack_http_verification_mode_none_triggers_oses012(self) -> None:
        yml = "xpack.security.http.ssl.verification_mode: none\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "es.yml")))

    def test_oses_transport_legacy_tls10_triggers_oses012(self) -> None:
        yml = "plugins.security.ssl.transport.enabled_protocols: [TLSv1.0, TLSv1.2]\n"
        self.assertIn("OSES-012", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "os.yml")))

    def test_oses_kibana_insecure_cookies_triggers_oses010(self) -> None:
        yml = "server.ssl.enabled: true\nxpack.security.secureCookies: false\n"
        self.assertIn("OSES-010", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "kibana.yml")))

    def test_oses_internal_users_kibanaserver_demo_hash_triggers_oses014(self) -> None:
        yml = 'kibanaserver:\n  hash: "$2a$12$4AcgAt3xwOWadA5s5blL6ev39OXDNhmOesEoo33eZtrq2N0YrU3H."\n'
        self.assertIn("OSES-014", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "internal_users.yml")))

    def test_oses_internal_users_empty_hash_triggers_oses014(self) -> None:
        yml = 'empty_admin:\n  hash: ""\n'
        self.assertIn("OSES-014", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "internal_users.yml")))

    def test_oses_roles_mapping_wildcard_user_triggers_oses003(self) -> None:
        yml = "superuser:\n  users:\n    - '*'\n"
        self.assertIn("OSES-003", _rule_ids(oses.audit_roles_and_mappings(oses.parse_yaml_stdlib(yml), yml, "rm.yml")))

    def test_oses_script_allowed_types_list_inline_triggers_oses011(self) -> None:
        yml = "script.allowed_types: [inline]\n"
        self.assertIn("OSES-011", _rule_ids(oses.audit_node_and_dashboard_yaml(oses.parse_yaml_stdlib(yml), yml, "os.yml")))

    def test_oses_index_template_field_limit_excessive_triggers_oses013(self) -> None:
        tpl = {"template": {"mappings": {"dynamic": "strict"}, "settings": {"index.mapping.total_fields.limit": 5000}}}
        self.assertIn("OSES-013", _rule_ids(oses.audit_opensearch_json(tpl, "tpl.json")))

    def test_oses_gcs_snapshot_repo_unencrypted_triggers_oses007(self) -> None:
        repo = {"name": "gcs_snaps", "type": "gcs", "settings": {"bucket": "siem-gcs"}}
        self.assertIn("OSES-007", _rule_ids(oses.audit_opensearch_json(repo, "gcs.json")))

    def test_oses_skips_sigma_yaml_without_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rule.yml"
            p.write_text("title: Sigma\nlogsource:\n  product: linux\ndetection:\n  sel:\n    a: b\n  condition: sel\n", encoding="utf-8")
            self.assertEqual(oses.audit_file(p), [])

    def test_oses_cli_json_output_and_exit_2_on_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "opensearch.yml"
            out = Path(tmp) / "os_rep.json"
            p.write_text("plugins.security.ssl.transport.enabled: false\n", encoding="utf-8")
            rc = oses.main(["--target", str(p), "--json", str(out), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["pack"], "LS-123 / tool_263")
            self.assertGreaterEqual(data["findings_total"], 1)

    def test_siem_ssrf_detector_blocks_localhost_and_internal_suffix(self) -> None:
        self.assertTrue(siem._is_ssrf_risk_url("https://localhost/api")[0])
        self.assertTrue(siem._is_ssrf_risk_url("https://metadata.google.internal/computeMetadata/v1")[0])
        self.assertTrue(siem._is_ssrf_risk_url("https://192.168.1.10/hook")[0])
        self.assertTrue(siem._is_ssrf_risk_url("https://127.0.0.1:8080/hook")[0])
        self.assertFalse(siem._is_ssrf_risk_url("https://soar.secops-cloud.example.com/v2/events")[0])

    def test_siem_sigma_empty_test_cases_triggers_siem010(self) -> None:
        yml = (
            "title: Valid Meta Missing Tests\nid: 1234-5678\nstatus: stable\nlevel: high\n"
            "tags:\n  - attack.exfiltration\nlogsource:\n  product: aws\n"
            "detection:\n  sel:\n    eventName: GetObject\n  condition: sel\n"
            "test_cases: []\n"
        )
        self.assertIn("SIEM-010", _rule_ids(siem.audit_sigma_yaml(yml, "notest.yml")))

    def test_siem_json_embedded_sigma_rules_wildcard_suppression_triggers(self) -> None:
        doc = {"siem_pipeline": {"sigma_rules": [{"title": "RuleA", "id": "1", "condition": "sel", "mitre_tags": ["attack.t1078"], "wildcard_suppression": True}]}}
        self.assertIn("SIEM-001", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_embedded_timestamp_backdated_alert_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"timestamp_governance": {"preserve_server_ingest_timestamp": True, "max_clock_skew_seconds": 60, "alert_on_backdated_events": False}}}
        self.assertIn("SIEM-002", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_multi_tenancy_missing_context_header_triggers(self) -> None:
        doc = {"siem_pipeline": {"multi_tenancy": {"tenant_partition_enforced": True, "cross_tenant_joins_allowed": False, "require_tenant_context_header": False}}}
        self.assertIn("SIEM-003", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_backpressure_lag_alert_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"backpressure_alerts": {"dropped_events_alert_enabled": True, "buffer_utilization_alert_pct": 80, "ingestion_lag_sla_alert_enabled": False}}}
        self.assertIn("SIEM-004", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_merkle_anchoring_disabled_triggers(self) -> None:
        doc = {"siem_pipeline": {"tamper_evidence": {"hash_chain_enabled": True, "hash_algorithm": "sha256", "merkle_anchoring_enabled": False}}}
        self.assertIn("SIEM-005", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_soar_webhook_missing_ssrf_allowlist_triggers(self) -> None:
        doc = {"siem_pipeline": {"soar_webhooks": [{"name": "wh", "url": "https://soar.example.com/h", "hmac_verification_enabled": True, "ssrf_egress_allowlist_enforced": False}]}}
        self.assertIn("SIEM-006", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_retention_no_dual_control_triggers(self) -> None:
        doc = {"siem_pipeline": {"retention_governance": {"legal_hold_enabled": True, "worm_lock_days": 365, "dual_control_retention_change": False}}}
        self.assertIn("SIEM-008", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_http_otlp_transport_triggers_siem011(self) -> None:
        doc = {"siem_pipeline": {"ingestion_transports": [{"name": "otel", "protocol": "http_otlp", "tls_enabled": False}]}}
        self.assertIn("SIEM-011", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_ti_feed_missing_checksum_triggers_siem012(self) -> None:
        doc = {"siem_pipeline": {"threat_intel_feeds": [{"name": "otx", "url": "https://otx.example.com/feed", "checksum_verified": False}]}}
        self.assertIn("SIEM-012", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_non_destructive_playbook_passes_siem013(self) -> None:
        doc = {"siem_pipeline": {"soar_playbooks": [{"name": "enrich_ticket", "actions": ["create_jira_ticket", "lookup_whois"]}]}}
        self.assertNotIn("SIEM-013", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_ecs_strict_passes_siem014(self) -> None:
        doc = {"siem_pipeline": {"schema_governance": {"standard": "ECS", "strict_validation_enabled": True}}}
        self.assertNotIn("SIEM-014", _rule_ids(siem.audit_siem_pipeline_json(doc, "s.json")))

    def test_siem_json_unrelated_json_returns_zero_findings(self) -> None:
        self.assertEqual(siem.audit_siem_pipeline_json({"package": "demo", "version": "1.0.0"}, "pkg.json"), [])

    def test_siem_merkle_odd_leaf_count_matches_duplication_rule(self) -> None:
        batch, root = _build_valid_hash_chain([
            {"seq": 1, "v": "alpha"},
            {"seq": 2, "v": "beta"},
            {"seq": 3, "v": "gamma"},
            {"seq": 4, "v": "delta"},
            {"seq": 5, "v": "epsilon"},
        ])
        ok, _ = siem.verify_hash_chain(batch, expected_merkle_root=root)
        self.assertTrue(ok)

    def test_siem_cli_json_output_and_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "good.json"
            out = Path(tmp) / "siem_out.json"
            p.write_text(json.dumps({"siem_pipeline": {"schema_governance": {"standard": "OCSF", "strict_validation_enabled": True}}}), encoding="utf-8")
            rc = siem.main(["--target", str(p), "--json", str(out), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["findings_total"], 0)

    def test_unified_gate_correlates_all_six_cos_chains_simultaneously(self) -> None:
        findings = [
            {"rule_id": "CHVC-001", "file_path": "u.xml"},
            {"rule_id": "SIEM-002", "file_path": "p.json"},
            {"rule_id": "OSES-001", "file_path": "o.yml"},
            {"rule_id": "OSES-009", "file_path": "o.yml"},
            {"rule_id": "OSES-011", "file_path": "o.yml"},
            {"rule_id": "SIEM-006", "file_path": "p.json"},
            {"rule_id": "OSES-007", "file_path": "r.json"},
            {"rule_id": "SIEM-005", "file_path": "p.json"},
            {"rule_id": "CHVC-009", "file_path": "v.toml"},
            {"rule_id": "SIEM-001", "file_path": "s.yml"},
            {"rule_id": "CHVC-007", "file_path": "u.xml"},
            {"rule_id": "SIEM-007", "file_path": "p.json"},
        ]
        chains = gate.correlate_kill_chains(findings)
        self.assertEqual({c.chain_id for c in chains}, {"COS-001", "COS-002", "COS-003", "COS-004", "COS-005", "COS-006"})


if __name__ == "__main__":
    unittest.main()
