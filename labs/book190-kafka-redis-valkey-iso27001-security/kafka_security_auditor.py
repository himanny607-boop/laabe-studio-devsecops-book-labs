#!/usr/bin/env python3
"""Book190 Pillar 1: Zero-Dependency Apache Kafka Event Streaming Security Auditor (KFK-001..KFK-025).

Aligned with LS-106 (ApacheKafkaEventStreamingGuard Pro) and tool_221.
Pure Python 3.11+ standard library only; zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

KAFKA_RULES: dict[str, dict[str, str]] = {
    "KFK-001": {"severity": "CRITICAL", "title": "Plaintext Kafka listener exposed", "iso": "A.8.20/A.8.24"},
    "KFK-002": {"severity": "HIGH", "title": "TLS 1.3 minimum protocol not enforced", "iso": "A.8.24"},
    "KFK-003": {"severity": "HIGH", "title": "Mutual TLS (ssl.client.auth=required) not enforced", "iso": "A.8.5/A.8.24"},
    "KFK-004": {"severity": "CRITICAL", "title": "Weak or plaintext SASL authentication mechanism", "iso": "A.8.5"},
    "KFK-005": {"severity": "CRITICAL", "title": "Inter-broker protocol not encrypted", "iso": "A.8.20/A.8.24"},
    "KFK-006": {"severity": "CRITICAL", "title": "Missing Kafka ACL authorizer", "iso": "A.5.15/A.8.3"},
    "KFK-007": {"severity": "CRITICAL", "title": "Fail-open ACL default (allow.everyone.if.no.acl.found=true)", "iso": "A.5.15"},
    "KFK-008": {"severity": "CRITICAL", "title": "Wildcard principal, topic, or ALL-operation ACL detected", "iso": "A.5.15/A.8.2"},
    "KFK-009": {"severity": "MEDIUM", "title": "Automatic topic creation enabled", "iso": "A.8.9"},
    "KFK-010": {"severity": "HIGH", "title": "Unclean leader election enabled (data loss/integrity risk)", "iso": "A.5.30/A.8.13"},
    "KFK-011": {"severity": "HIGH", "title": "Insufficient min.insync.replicas or replication factor", "iso": "A.5.30"},
    "KFK-012": {"severity": "HIGH", "title": "KRaft controller quorum listener lacks TLS/SASL protection", "iso": "A.8.20/A.8.24"},
    "KFK-013": {"severity": "HIGH", "title": "Legacy ZooKeeper mode exposed without mTLS/SASL", "iso": "A.8.9/A.8.20"},
    "KFK-014": {"severity": "CRITICAL", "title": "Hardcoded keystore, truststore, or JAAS password in config", "iso": "A.5.17/A.8.24"},
    "KFK-015": {"severity": "HIGH", "title": "TLS hostname verification disabled", "iso": "A.8.24"},
    "KFK-016": {"severity": "MEDIUM", "title": "Unbounded or excessive PII topic retention ceiling", "iso": "A.8.10"},
    "KFK-017": {"severity": "HIGH", "title": "Schema Registry unauthenticated or plaintext HTTP", "iso": "A.8.5/A.8.24"},
    "KFK-018": {"severity": "HIGH", "title": "Kafka Connect REST API unauthenticated or unrestricted client overrides", "iso": "A.8.3/A.8.9"},
    "KFK-019": {"severity": "HIGH", "title": "Broker authorizer audit logging disabled or ephemeral", "iso": "A.8.15"},
    "KFK-020": {"severity": "HIGH", "title": "Excessive or wildcard super.users list", "iso": "A.8.2"},
    "KFK-021": {"severity": "HIGH", "title": "Unencrypted broker data volume or missing KMS envelope encryption", "iso": "A.8.24"},
    "KFK-022": {"severity": "MEDIUM", "title": "Missing client producer/consumer byte-rate quotas", "iso": "A.8.6"},
    "KFK-023": {"severity": "MEDIUM", "title": "Excessive message.max.bytes ceiling (> 10 MB) without schema validation", "iso": "A.8.6/A.8.26"},
    "KFK-024": {"severity": "HIGH", "title": "Wildcard consumer group ACL enables offset hijacking", "iso": "A.5.15/A.8.3"},
    "KFK-025": {"severity": "HIGH", "title": "Unauthenticated or plaintext JMX metrics interface exposed", "iso": "A.8.5/A.8.16"},
}


@dataclass(frozen=True)
class KafkaFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    iso_control: str
    artifact: str = "kafka/server.properties"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_server_properties(text: str) -> dict[str, str]:
    """Parse Apache Kafka server.properties text into key-value pairs."""
    props: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def _as_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("true", "yes", "1", "on")


def _as_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def audit_kafka_posture(posture: dict[str, Any]) -> dict[str, Any]:
    """Evaluate an Apache Kafka cluster posture dictionary against KFK-001..KFK-025."""
    findings: list[KafkaFinding] = []
    props = posture.get("broker_properties", {})
    acls = posture.get("acls", [])
    topics = posture.get("topics", [])
    sr = posture.get("schema_registry", {})
    connect = posture.get("kafka_connect", {})
    jmx = posture.get("jmx", {})
    storage = posture.get("storage", {})
    quotas = posture.get("quotas", {})
    audit_cfg = posture.get("audit_logging", {})

    def add(rule_id: str, message: str, remediation: str, artifact: str = "kafka/server.properties") -> None:
        meta = KAFKA_RULES[rule_id]
        findings.append(
            KafkaFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                message=message,
                remediation=remediation,
                iso_control=meta["iso"],
                artifact=artifact,
            )
        )

    # KFK-001: Plaintext listeners
    listeners = str(props.get("listeners", ""))
    listener_map = str(props.get("listener.security.protocol.map", ""))
    if "PLAINTEXT://" in listeners.upper() or ":PLAINTEXT" in listener_map.upper() or not listeners:
        add(
            "KFK-001",
            f"Plaintext listener detected in listeners='{listeners}' / map='{listener_map}'.",
            "Replace PLAINTEXT with SASL_SSL or SSL across all client and internal listeners.",
        )

    # KFK-002: TLS 1.3 enforced
    enabled_protos = [p.strip() for p in str(props.get("ssl.enabled.protocols", "")).split(",") if p.strip()]
    ssl_proto = str(props.get("ssl.protocol", ""))
    if not enabled_protos or any(p in ("TLSv1", "TLSv1.1", "TLSv1.2", "SSLv3") for p in enabled_protos) or "TLSv1.3" not in enabled_protos or ssl_proto != "TLSv1.3":
        add(
            "KFK-002",
            f"Weak or incomplete TLS protocol configuration: ssl.protocol='{ssl_proto}', ssl.enabled.protocols='{enabled_protos}'.",
            "Set ssl.protocol=TLSv1.3 and ssl.enabled.protocols=TLSv1.3.",
        )

    # KFK-003: Client mTLS required
    if str(props.get("ssl.client.auth", "")).strip().lower() != "required":
        add(
            "KFK-003",
            f"ssl.client.auth is '{props.get('ssl.client.auth', 'unset')}', not 'required'.",
            "Set ssl.client.auth=required to enforce mutual TLS client certificates.",
        )

    # KFK-004: Strong SASL mechanisms
    sasl_mechs = [m.strip().upper() for m in str(props.get("sasl.enabled.mechanisms", "")).split(",") if m.strip()]
    allowed_strong = {"SCRAM-SHA-512", "OAUTHBEARER", "GSSAPI"}
    if not sasl_mechs or any(m not in allowed_strong for m in sasl_mechs):
        add(
            "KFK-004",
            f"Weak or missing SASL mechanisms: {sasl_mechs}.",
            "Restrict sasl.enabled.mechanisms to SCRAM-SHA-512, OAUTHBEARER, or GSSAPI over SASL_SSL.",
        )

    # KFK-005: Inter-broker encrypted
    inter_proto = str(props.get("security.inter.broker.protocol", "")).strip().upper()
    if inter_proto not in ("SASL_SSL", "SSL"):
        add(
            "KFK-005",
            f"security.inter.broker.protocol is '{inter_proto or 'unset'}', exposing east-west replication.",
            "Set security.inter.broker.protocol=SASL_SSL.",
        )

    # KFK-006: Authorizer configured
    authorizer = str(props.get("authorizer.class.name", "")).strip()
    valid_auths = {
        "org.apache.kafka.metadata.authorizer.StandardAuthorizer",
        "kafka.security.authorizer.AclAuthorizer",
    }
    if authorizer not in valid_auths:
        add(
            "KFK-006",
            f"authorizer.class.name is '{authorizer or 'unset'}', leaving broker authorization unguarded.",
            "Configure org.apache.kafka.metadata.authorizer.StandardAuthorizer (KRaft).",
        )

    # KFK-007: Fail-open ACL default
    if _as_bool(props.get("allow.everyone.if.no.acl.found", True), True):
        add(
            "KFK-007",
            "allow.everyone.if.no.acl.found is true (or unset, defaulting unsafe).",
            "Set allow.everyone.if.no.acl.found=false to guarantee fail-closed authorization.",
        )

    # KFK-008: Wildcard principal / topic / ALL operation ACL
    bad_acls = []
    for acl in acls:
        pr = str(acl.get("principal", ""))
        rt = str(acl.get("resource_type", "")).upper()
        rn = str(acl.get("resource_name", ""))
        op = str(acl.get("operation", "")).upper()
        if pr == "User:*" or (rt == "TOPIC" and rn == "*") or op == "ALL":
            bad_acls.append(f"{pr}:{rt}:{rn}:{op}")
    if bad_acls:
        add(
            "KFK-008",
            f"Overly permissive wildcard ACL entries found: {', '.join(bad_acls[:4])}.",
            "Scope ACLs to named service principals, explicit topic prefixes, and minimal Read/Write/Describe operations.",
            artifact="kafka/acls.json",
        )

    # KFK-009: Auto topic creation
    if _as_bool(props.get("auto.create.topics.enable", True), True):
        add(
            "KFK-009",
            "auto.create.topics.enable is true, permitting shadow topics without governance.",
            "Set auto.create.topics.enable=false and provision topics via GitOps IaC.",
        )

    # KFK-010: Unclean leader election
    if _as_bool(props.get("unclean.leader.election.enable", False), False):
        add(
            "KFK-010",
            "unclean.leader.election.enable=true permits out-of-sync brokers to drop committed events.",
            "Set unclean.leader.election.enable=false.",
        )

    # KFK-011: Durability baseline
    min_isr = _as_int(props.get("min.insync.replicas", 1), 1)
    rep_fac = _as_int(props.get("default.replication.factor", 1), 1)
    if min_isr < 2 or rep_fac < 3:
        add(
            "KFK-011",
            f"Weak durability settings: min.insync.replicas={min_isr}, default.replication.factor={rep_fac}.",
            "Set default.replication.factor>=3 and min.insync.replicas>=2.",
        )

    # KFK-012: KRaft controller quorum listener protection
    process_roles = str(props.get("process.roles", "")).lower()
    ctrl_names = [c.strip() for c in str(props.get("controller.listener.names", "")).split(",") if c.strip()]
    ctrl_secure = False
    if "controller" in process_roles or ctrl_names:
        for cn in ctrl_names:
            if f"{cn}:SASL_SSL" in listener_map.upper() or f"{cn}:SSL" in listener_map.upper():
                ctrl_secure = True
        if not ctrl_secure:
            add(
                "KFK-012",
                f"KRaft controller listener(s) {ctrl_names} lack SASL_SSL/SSL mapping in '{listener_map}'.",
                "Map CONTROLLER listener to SASL_SSL in listener.security.protocol.map.",
            )

    # KFK-013: Legacy ZooKeeper mode without security
    zk_connect = str(props.get("zookeeper.connect", "")).strip()
    zk_tls = _as_bool(props.get("zookeeper.ssl.client.enable", False), False)
    zk_acl = _as_bool(props.get("zookeeper.set.acl", False), False)
    if zk_connect and (not zk_tls or not zk_acl):
        add(
            "KFK-013",
            f"Legacy zookeeper.connect='{zk_connect}' lacks zookeeper.ssl.client.enable=true and zookeeper.set.acl=true.",
            "Migrate to KRaft mode or enforce ZooKeeper mTLS + SASL ACLs immediately.",
        )

    # KFK-014: Hardcoded passwords in server.properties
    secret_keys = [
        "ssl.keystore.password",
        "ssl.key.password",
        "ssl.truststore.password",
        "sasl.jaas.config",
    ]
    leaked_keys = []
    for sk in secret_keys:
        val = str(props.get(sk, ""))
        if val and not (val.startswith("${vault:") or val.startswith("${file:") or val.startswith("${env:") or val.startswith("${kms:")):
            if sk != "sasl.jaas.config" or "password=" in val.lower():
                leaked_keys.append(sk)
    if leaked_keys:
        add(
            "KFK-014",
            f"Plaintext credential literals detected in {', '.join(leaked_keys)}.",
            "Inject TLS keystore and JAAS secrets via Kafka ConfigProvider (${vault:...} or ${file:...}).",
        )

    # KFK-015: Hostname verification
    if str(props.get("ssl.endpoint.identification.algorithm", "")).strip().upper() != "HTTPS":
        add(
            "KFK-015",
            f"ssl.endpoint.identification.algorithm is '{props.get('ssl.endpoint.identification.algorithm', '')}', disabling MITM hostname checks.",
            "Set ssl.endpoint.identification.algorithm=https.",
        )

    # KFK-016: PII / unbounded topic retention
    retention_issues = []
    default_ret = _as_int(props.get("log.retention.ms", -1), -1)
    if default_ret == -1 or default_ret > 30 * 86400 * 1000:
        retention_issues.append(f"default log.retention.ms={default_ret}")
    for t in topics:
        ret = _as_int(t.get("retention_ms", -1), -1)
        if t.get("contains_pii", False) and (ret == -1 or ret > 7 * 86400 * 1000):
            retention_issues.append(f"PII topic {t.get('name')} retention_ms={ret}")
    if retention_issues:
        add(
            "KFK-016",
            f"Excessive or unbounded topic retention: {'; '.join(retention_issues[:4])}.",
            "Cap default retention <= 30d and PII topic retention <= 7d (604800000 ms) with crypto-shredding.",
            artifact="kafka/topics.json",
        )

    # KFK-017: Schema Registry TLS + Auth
    sr_url = str(sr.get("url", ""))
    sr_auth = str(sr.get("authentication_method", "")).upper()
    if not sr_url.startswith("https://") or sr_auth not in ("MTLS", "OAUTHBEARER", "BASIC_OVER_TLS", "RBAC"):
        add(
            "KFK-017",
            f"Schema Registry insecure: url='{sr_url}', auth='{sr_auth or 'NONE'}'.",
            "Enforce HTTPS with TLS 1.3 and mTLS/OAuthBearer RBAC on Schema Registry.",
            artifact="kafka/schema-registry.properties",
        )

    # KFK-018: Kafka Connect REST security & override policy
    conn_tls = _as_bool(connect.get("rest_tls_enabled", False), False)
    conn_auth = _as_bool(connect.get("rest_auth_enabled", False), False)
    override_pol = str(connect.get("connector_client_config_override_policy", "All")).strip()
    if not conn_tls or not conn_auth or override_pol.lower() == "all":
        add(
            "KFK-018",
            f"Kafka Connect exposure: rest_tls={conn_tls}, rest_auth={conn_auth}, override_policy='{override_pol}'.",
            "Enable HTTPS + auth on Connect REST API and set connector.client.config.override.policy=Principal or None.",
            artifact="kafka/connect-distributed.properties",
        )

    # KFK-019: Broker authorizer audit logging
    if not _as_bool(audit_cfg.get("authorizer_audit_enabled", False), False) or not _as_bool(audit_cfg.get("worm_sink_enabled", False), False):
        add(
            "KFK-019",
            "Kafka authorizer audit logging or immutable WORM SIEM forwarding is disabled.",
            "Enable kafka.authorizer.logger at INFO/DEBUG and stream JSON audit records to immutable WORM storage.",
            artifact="kafka/log4j2.yaml",
        )

    # KFK-020: Excessive or wildcard super.users
    super_users = [u.strip() for u in str(props.get("super.users", "")).split(";") if u.strip()]
    if not super_users or any("*" in u for u in super_users) or len(super_users) > 3:
        add(
            "KFK-020",
            f"Unsafe super.users configuration ({len(super_users)} entries): {super_users}.",
            "Limit super.users strictly to <= 3 explicit broker/controller principals with zero wildcards.",
        )

    # KFK-021: Storage encryption & KMS envelope
    if not _as_bool(storage.get("volume_encrypted", False), False) or not _as_bool(storage.get("kms_envelope_encryption", False), False):
        add(
            "KFK-021",
            "Broker log volumes lack disk encryption or sensitive topics lack KMS envelope encryption.",
            "Enable customer-managed KMS volume encryption and client-side envelope encryption for regulated topics.",
            artifact="kafka/storage.json",
        )

    # KFK-022: Client quotas
    prod_rate = _as_int(quotas.get("producer_byte_rate", 0), 0)
    cons_rate = _as_int(quotas.get("consumer_byte_rate", 0), 0)
    req_pct = _as_int(quotas.get("request_percentage", 0), 0)
    if prod_rate <= 0 or cons_rate <= 0 or req_pct <= 0:
        add(
            "KFK-022",
            f"Missing client quotas: producer_byte_rate={prod_rate}, consumer_byte_rate={cons_rate}, request_percentage={req_pct}.",
            "Enforce per-principal producer/consumer byte-rate and request-percentage quotas to mitigate DoS.",
            artifact="kafka/quotas.json",
        )

    # KFK-023: Message max bytes ceiling
    max_bytes = _as_int(props.get("message.max.bytes", 1048576), 1048576)
    schema_val = _as_bool(sr.get("broker_schema_validation_enabled", False), False)
    if max_bytes > 10 * 1024 * 1024 or not schema_val:
        add(
            "KFK-023",
            f"Unsafe message ceiling or missing schema validation: message.max.bytes={max_bytes}, schema_validation={schema_val}.",
            "Cap message.max.bytes <= 10485760 (10 MiB) and enable broker/producer schema validation.",
        )

    # KFK-024: Wildcard consumer group ACL
    bad_groups = [
        acl for acl in acls
        if str(acl.get("resource_type", "")).upper() == "GROUP" and str(acl.get("resource_name", "")) == "*"
    ]
    if bad_groups:
        add(
            "KFK-024",
            f"Wildcard consumer group ACL(s) detected ({len(bad_groups)}), permitting offset hijacking.",
            "Bind consumer principals strictly to prefixed consumer group IDs (e.g., billing-svc-*).",
            artifact="kafka/acls.json",
        )

    # KFK-025: JMX authentication & TLS
    if _as_bool(jmx.get("enabled", True), True):
        if not _as_bool(jmx.get("authenticate", False), False) or not _as_bool(jmx.get("ssl", False), False):
            add(
                "KFK-025",
                f"JMX port exposed insecurely: authenticate={jmx.get('authenticate')}, ssl={jmx.get('ssl')}.",
                "Require com.sun.management.jmxremote.authenticate=true and .ssl=true, or bind JMX strictly to loopback.",
                artifact="kafka/jvm-opts.conf",
            )

    deduction = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    return {
        "pillar": "apache_kafka",
        "sku_alignment": "LS-106 ApacheKafkaEventStreamingGuard Pro / tool_221",
        "rules_evaluated": len(KAFKA_RULES),
        "finding_count": len(findings),
        "score": score,
        "findings": [f.to_dict() for f in findings],
    }


def build_hardened_kafka_baseline() -> dict[str, Any]:
    """Return a 100/100 hardened Apache Kafka KRaft cluster posture."""
    return {
        "broker_properties": {
            "process.roles": "broker,controller",
            "listeners": "SASL_SSL://0.0.0.0:9093,CONTROLLER://0.0.0.0:9094",
            "listener.security.protocol.map": "SASL_SSL:SASL_SSL,CONTROLLER:SASL_SSL",
            "controller.listener.names": "CONTROLLER",
            "security.inter.broker.protocol": "SASL_SSL",
            "ssl.protocol": "TLSv1.3",
            "ssl.enabled.protocols": "TLSv1.3",
            "ssl.client.auth": "required",
            "ssl.endpoint.identification.algorithm": "https",
            "sasl.enabled.mechanisms": "SCRAM-SHA-512,OAUTHBEARER",
            "authorizer.class.name": "org.apache.kafka.metadata.authorizer.StandardAuthorizer",
            "allow.everyone.if.no.acl.found": "false",
            "auto.create.topics.enable": "false",
            "unclean.leader.election.enable": "false",
            "min.insync.replicas": "2",
            "default.replication.factor": "3",
            "super.users": "User:kafka-broker-svc;User:kafka-ctrl-svc",
            "ssl.keystore.password": "${vault:secret/data/kafka#keystore_pw}",
            "ssl.key.password": "${vault:secret/data/kafka#key_pw}",
            "ssl.truststore.password": "${vault:secret/data/kafka#truststore_pw}",
            "sasl.jaas.config": "${file:/run/secrets/kafka_jaas.conf}",
            "log.retention.ms": "604800000",
            "message.max.bytes": "4194304",
        },
        "acls": [
            {"principal": "User:payments-producer", "resource_type": "TOPIC", "resource_name": "payments.tx.v1", "operation": "WRITE"},
            {"principal": "User:ledger-consumer", "resource_type": "TOPIC", "resource_name": "payments.tx.v1", "operation": "READ"},
            {"principal": "User:ledger-consumer", "resource_type": "GROUP", "resource_name": "ledger-cg-prod", "operation": "READ"},
        ],
        "topics": [
            {"name": "payments.tx.v1", "contains_pii": True, "retention_ms": 259200000},
            {"name": "telemetry.metrics.v1", "contains_pii": False, "retention_ms": 1209600000},
        ],
        "schema_registry": {
            "url": "https://sr.internal.laabe.io:8081",
            "authentication_method": "MTLS",
            "broker_schema_validation_enabled": True,
        },
        "kafka_connect": {
            "rest_tls_enabled": True,
            "rest_auth_enabled": True,
            "connector_client_config_override_policy": "Principal",
        },
        "audit_logging": {
            "authorizer_audit_enabled": True,
            "worm_sink_enabled": True,
        },
        "storage": {
            "volume_encrypted": True,
            "kms_envelope_encryption": True,
        },
        "quotas": {
            "producer_byte_rate": 10485760,
            "consumer_byte_rate": 20971520,
            "request_percentage": 50,
        },
        "jmx": {
            "enabled": True,
            "authenticate": True,
            "ssl": True,
        },
    }


def build_vulnerable_kafka_sample() -> dict[str, Any]:
    """Return a vulnerable Kafka posture triggering all 25 KFK rules."""
    return {
        "broker_properties": {
            "process.roles": "broker,controller",
            "listeners": "PLAINTEXT://0.0.0.0:9092,CONTROLLER://0.0.0.0:9094",
            "listener.security.protocol.map": "PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT",
            "controller.listener.names": "CONTROLLER",
            "zookeeper.connect": "zk1.internal:2181",
            "zookeeper.ssl.client.enable": "false",
            "zookeeper.set.acl": "false",
            "security.inter.broker.protocol": "PLAINTEXT",
            "ssl.protocol": "TLSv1.2",
            "ssl.enabled.protocols": "TLSv1.1,TLSv1.2",
            "ssl.client.auth": "none",
            "ssl.endpoint.identification.algorithm": "",
            "sasl.enabled.mechanisms": "PLAIN",
            "authorizer.class.name": "",
            "allow.everyone.if.no.acl.found": "true",
            "auto.create.topics.enable": "true",
            "unclean.leader.election.enable": "true",
            "min.insync.replicas": "1",
            "default.replication.factor": "1",
            "super.users": "User:*;User:admin1;User:admin2;User:admin3",
            "ssl.keystore.password": "SuperSecretPlaintext123!",
            "sasl.jaas.config": "org.apache.kafka.common.security.plain.PlainLoginModule required username='admin' password='hardcoded';",
            "log.retention.ms": "-1",
            "message.max.bytes": "52428800",
        },
        "acls": [
            {"principal": "User:*", "resource_type": "TOPIC", "resource_name": "*", "operation": "ALL"},
            {"principal": "User:any-app", "resource_type": "GROUP", "resource_name": "*", "operation": "READ"},
        ],
        "topics": [
            {"name": "customer.pii.events", "contains_pii": True, "retention_ms": -1},
        ],
        "schema_registry": {
            "url": "http://sr.internal:8081",
            "authentication_method": "NONE",
            "broker_schema_validation_enabled": False,
        },
        "kafka_connect": {
            "rest_tls_enabled": False,
            "rest_auth_enabled": False,
            "connector_client_config_override_policy": "All",
        },
        "audit_logging": {
            "authorizer_audit_enabled": False,
            "worm_sink_enabled": False,
        },
        "storage": {
            "volume_encrypted": False,
            "kms_envelope_encryption": False,
        },
        "quotas": {
            "producer_byte_rate": 0,
            "consumer_byte_rate": 0,
            "request_percentage": 0,
        },
        "jmx": {
            "enabled": True,
            "authenticate": False,
            "ssl": False,
        },
    }
