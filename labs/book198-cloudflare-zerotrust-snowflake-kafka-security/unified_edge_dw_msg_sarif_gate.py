#!/usr/bin/env python3
"""
Unified Edge Zero Trust, Snowflake RBAC & Kafka/Redis SARIF 2.1.0 Security Gate
(Enterprise Crown Suite: LS-100 / $699 200-Seat License).

Correlates findings across three production security planes:
  1. Edge Zero Trust (`cloudflare_zerotrust_auditor.py` — LS-112 / tool_237, CFZT-001..015)
  2. Cloud Data Warehouse (`snowflake_rbac_masking_auditor.py` — LS-113 / tool_238, SNWK-001..015)
  3. Distributed Messaging & Cache (`kafka_redis_security_auditor.py` — LS-114 / tool_239, MSGK-001..015)

Adds:
  - 6 Cross-Layer Kill-Chain Correlation Rules (EZDM-001..EZDM-006)
  - 5-Framework Compliance Scorecard (SOC 2, ISO 27001:2022, PCI-DSS 4.0, NIST SP 800-207, GDPR Art. 32)
  - Standard OASIS SARIF 2.1.0 JSON Generator
  - Deterministic Posture Risk Score (0-100), Posture Grade (A-F), and CI/CD CLI Gate exit codes

Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    from . import cloudflare_zerotrust_auditor as cf_mod
    from . import kafka_redis_security_auditor as msg_mod
    from . import snowflake_rbac_masking_auditor as snwk_mod
except ImportError:
    import cloudflare_zerotrust_auditor as cf_mod  # type: ignore[no-redef]
    import kafka_redis_security_auditor as msg_mod  # type: ignore[no-redef]
    import snowflake_rbac_masking_auditor as snwk_mod  # type: ignore[no-redef]

SUITE_NAME = "Unified Edge Zero Trust, Snowflake RBAC & Kafka/Redis SARIF 2.1.0 Gate"
SUITE_SKU = "LS-100"
SUITE_PRICE = "$699"
SUITE_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}
SARIF_SCORE_MAP = {
    "CRITICAL": "9.6",
    "HIGH": "8.0",
    "MEDIUM": "5.4",
    "LOW": "2.6",
}

COMPLIANCE_FRAMEWORKS = [
    ("SOC2", "SOC 2 Type II"),
    ("ISO27001", "ISO/IEC 27001:2022"),
    ("PCI-DSS-4.0", "PCI-DSS 4.0"),
    ("NIST-SP-800-207", "NIST SP 800-207 Zero Trust"),
    ("GDPR", "GDPR Art. 32"),
]

CORRELATION_RULES: dict[str, dict[str, Any]] = {
    "EZDM-001": {
        "id": "EZDM-001",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Edge Secret/Access Bypass to Snowflake ACCOUNTADMIN Pivot",
        "required_planes": ["edge", "warehouse"],
        "edge_triggers": {"CFZT-005", "CFZT-006", "CFZT-011"},
        "warehouse_triggers": {"SNWK-001", "SNWK-004", "SNWK-007"},
        "messaging_triggers": set(),
        "cwe": "CWE-269",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.2",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Cloudflare Edge authentication or Worker secret flaw ({edge_ids}) combined with Snowflake "
            "RBAC escalation, missing network policy, or static service password ({warehouse_ids}) "
            "creates a direct Internet-to-ACCOUNTADMIN takeover path."
        ),
        "remediation": (
            "Move Worker credentials to encrypted secret_text bindings, verify Cf-Access-Jwt-Assertion "
            "(LS-112), enforce Snowflake Network Policies + RSA key-pair auth, and eliminate transitive "
            "RBAC grants to ACCOUNTADMIN (LS-113)."
        ),
    },
    "EZDM-002": {
        "id": "EZDM-002",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Origin-Cloaking Bypass to Redis/Valkey RCE or Kafka Broker Lateral Movement",
        "required_planes": ["edge", "messaging"],
        "edge_triggers": {"CFZT-003", "CFZT-008", "CFZT-013"},
        "warehouse_triggers": set(),
        "messaging_triggers": {"MSGK-001", "MSGK-002", "MSGK-003", "MSGK-004", "MSGK-009", "MSGK-010"},
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-1.3.1",
            "NIST-SP-800-207-T2",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Cloudflare WAF, API Shield, or Tunnel origin-cloaking weakness ({edge_ids}) paired with "
            "exposed Redis/Valkey RCE/ACL or fail-open Kafka broker listeners ({messaging_ids}) enables "
            "direct perimeter bypass into internal cache and streaming infrastructure."
        ),
        "remediation": (
            "Enforce outbound-only cloudflared origin cloaking with active WAF/API Shield blocking (LS-112), "
            "disable Redis default/dangerous commands over mTLS, and lock Kafka to SASL_SSL + fail-closed ACLs (LS-114)."
        ),
    },
    "EZDM-003": {
        "id": "EZDM-003",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Streaming CDC Poisoning to Unmasked Snowflake PII Exfiltration",
        "required_planes": ["messaging", "warehouse"],
        "edge_triggers": set(),
        "warehouse_triggers": {"SNWK-008", "SNWK-009", "SNWK-010", "SNWK-013"},
        "messaging_triggers": {"MSGK-009", "MSGK-010", "MSGK-013"},
        "cwe": "CWE-200",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.11",
            "PCI-DSS-4.0-3.4.1",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Kafka plaintext transport, fail-open ACLs, or unauthenticated Schema Registry ({messaging_ids}) "
            "paired with missing Snowflake Dynamic Data Masking, Row Access Policy, or broad Storage Integration "
            "({warehouse_ids}) exposes Snowpipe Streaming pipelines to data poisoning and raw PII extraction."
        ),
        "remediation": (
            "Enforce Kafka SASL_SSL + StandardAuthorizer + Schema Registry mTLS (LS-114) and apply "
            "Snowflake tag-based DDM, fail-closed RAP, and prefix-scoped Storage Integrations (LS-113)."
        ),
    },
    "EZDM-004": {
        "id": "EZDM-004",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Public R2 Bucket & Outbound Data Share Shadow Exfiltration",
        "required_planes": ["edge", "warehouse"],
        "edge_triggers": {"CFZT-001", "CFZT-012"},
        "warehouse_triggers": {"SNWK-012", "SNWK-013"},
        "messaging_triggers": {"MSGK-006", "MSGK-014"},
        "cwe": "CWE-200",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.5.14",
            "PCI-DSS-4.0-3.5.1",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Public Cloudflare R2 exposure or weak edge TLS ({edge_ids}) combined with ungoverned Snowflake "
            "Secure Data Sharing / Reader Accounts / Storage Integrations ({warehouse_ids}) enables silent "
            "multi-terabyte shadow exfiltration outside organizational boundaries."
        ),
        "remediation": (
            "Disable public r2.dev endpoints on non-public buckets with Full Strict TLS (LS-112) and "
            "restrict Snowflake Shares strictly to SECURE VIEWs with prefix-scoped Storage Integrations (LS-113)."
        ),
    },
    "EZDM-005": {
        "id": "EZDM-005",
        "severity": "CRITICAL",
        "title": "Cross-Layer Kill Chain: Tri-Layer Forensic Telemetry Blinding",
        "required_planes": ["any_two"],
        "edge_triggers": {"CFZT-015"},
        "warehouse_triggers": {"SNWK-015"},
        "messaging_triggers": {"MSGK-007", "MSGK-015"},
        "cwe": "CWE-778",
        "compliance": [
            "SOC2-CC7.2",
            "ISO27001-A.8.15",
            "PCI-DSS-4.0-10.2.1",
            "NIST-SP-800-207-T5",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Simultaneous audit telemetry blind spots across multiple architectural planes "
            "(edge={edge_ids}, warehouse={warehouse_ids}, messaging={messaging_ids}) eliminate end-to-end "
            "breach traceability during lateral movement and bulk data extraction."
        ),
        "remediation": (
            "Activate Cloudflare Logpush with PII redaction (LS-112), export Snowflake ACCESS_HISTORY/"
            "LOGIN_HISTORY (LS-113), and forward Redis ACL logs + Kafka authorizer logs to SIEM (LS-114)."
        ),
    },
    "EZDM-006": {
        "id": "EZDM-006",
        "severity": "HIGH",
        "title": "Cross-Layer Kill Chain: End-to-End Zero Trust Cryptographic & Transport Downgrade",
        "required_planes": ["any_two"],
        "edge_triggers": {"CFZT-001", "CFZT-002", "CFZT-007", "CFZT-010"},
        "warehouse_triggers": {"SNWK-005", "SNWK-006"},
        "messaging_triggers": {"MSGK-004", "MSGK-008", "MSGK-012"},
        "cwe": "CWE-327",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "detail_template": (
            "Zero Trust cryptographic and transport downgrades spanning multiple planes "
            "(edge={edge_ids}, warehouse={warehouse_ids}, messaging={messaging_ids}) violate "
            "NIST SP 800-207 Tenet 3 end-to-end mTLS and PrivateLink isolation."
        ),
        "remediation": (
            "Enforce Cloudflare Full (Strict) TLS 1.3 + mTLS + DNSSEC/CAA (LS-112), Snowflake PrivateLink "
            "+ MFA/SSO (LS-113), and Redis TLS 1.3 mTLS + Kafka KRaft Controller Quorum TLS (LS-114)."
        ),
    },
}


@dataclass
class UnifiedFinding:
    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    tool: str = SUITE_NAME
    sku: str = SUITE_SKU
    plane: str = "correlation"
    line: int = 1
    source_file: str = "unified-architecture"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def correlate_kill_chains(
    edge_findings: list[dict[str, Any]],
    warehouse_findings: list[dict[str, Any]],
    messaging_findings: list[dict[str, Any]],
) -> list[UnifiedFinding]:
    edge_ids = {f["rule_id"] for f in edge_findings}
    wh_ids = {f["rule_id"] for f in warehouse_findings}
    msg_ids = {f["rule_id"] for f in messaging_findings}

    correlated: list[UnifiedFinding] = []
    for cid, spec in CORRELATION_RULES.items():
        e_hit = sorted(edge_ids & spec["edge_triggers"])
        w_hit = sorted(wh_ids & spec["warehouse_triggers"])
        m_hit = sorted(msg_ids & spec["messaging_triggers"])

        req = spec["required_planes"]
        triggered = False
        if req == ["any_two"]:
            active_planes = sum(1 for h in (e_hit, w_hit, m_hit) if h)
            triggered = active_planes >= 2
        else:
            plane_map = {"edge": bool(e_hit), "warehouse": bool(w_hit), "messaging": bool(m_hit)}
            triggered = all(plane_map[p] for p in req)

        if triggered:
            detail = spec["detail_template"].format(
                edge_ids=", ".join(e_hit) if e_hit else "none",
                warehouse_ids=", ".join(w_hit) if w_hit else "none",
                messaging_ids=", ".join(m_hit) if m_hit else "none",
            )
            correlated.append(
                UnifiedFinding(
                    rule_id=cid,
                    severity=spec["severity"],
                    title=spec["title"],
                    resource="cross-layer:edge-dw-messaging",
                    detail=detail,
                    remediation=spec["remediation"],
                    cwe=spec["cwe"],
                    compliance=list(spec["compliance"]),
                    tool=SUITE_NAME,
                    sku=SUITE_SKU,
                    plane="correlation",
                    line=1,
                    source_file="cross-layer-correlation",
                )
            )
    return correlated


def build_compliance_scorecard(all_findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    scorecard: dict[str, dict[str, Any]] = {}
    for prefix, label in COMPLIANCE_FRAMEWORKS:
        impacted_controls: set[str] = set()
        violating_rules: set[str] = set()
        critical_or_high = 0
        for f in all_findings:
            matched = [c for c in f.get("compliance", []) if c.startswith(prefix)]
            if matched:
                impacted_controls.update(matched)
                violating_rules.add(f["rule_id"])
                if f["severity"] in ("CRITICAL", "HIGH"):
                    critical_or_high += 1
        scorecard[prefix] = {
            "framework": label,
            "status": "PASS" if not violating_rules else ("FAIL" if critical_or_high > 0 else "WARN"),
            "violating_rule_count": len(violating_rules),
            "violating_rules": sorted(violating_rules),
            "impacted_controls": sorted(impacted_controls),
        }
    return scorecard


def calculate_posture_score_and_grade(all_findings: list[dict[str, Any]]) -> tuple[int, str]:
    raw_risk = sum(SEVERITY_WEIGHTS.get(f["severity"], 0) for f in all_findings)
    risk_score = min(100, raw_risk)
    if risk_score == 0:
        grade = "A"
    elif risk_score <= 15:
        grade = "B"
    elif risk_score <= 35:
        grade = "C"
    elif risk_score <= 60:
        grade = "D"
    else:
        grade = "F"
    return risk_score, grade


def generate_sarif_210(all_findings: list[dict[str, Any]], exit_code: int = 0) -> dict[str, Any]:
    """Generate a standards-compliant OASIS SARIF 2.1.0 document."""
    rule_defs: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    all_catalogs: dict[str, dict[str, Any]] = {}
    all_catalogs.update(cf_mod.RULE_CATALOG)
    all_catalogs.update(snwk_mod.RULE_CATALOG)
    all_catalogs.update(msg_mod.RULE_CATALOG)
    all_catalogs.update(CORRELATION_RULES)

    for f in all_findings:
        rid = f["rule_id"]
        if rid not in rule_defs:
            cat = all_catalogs.get(rid, {})
            sev = f["severity"]
            rule_defs[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["remediation"]},
                "help": {
                    "text": f"{f['remediation']} | CWE: {f['cwe']} | Compliance: {', '.join(f.get('compliance', []))}"
                },
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(sev, "warning")},
                "properties": {
                    "tags": ["security", f.get("plane", "unified"), f["cwe"]] + list(f.get("compliance", [])),
                    "precision": "very-high",
                    "security-severity": SARIF_SCORE_MAP.get(sev, "5.0"),
                    "sku": f.get("sku", SUITE_SKU),
                },
            }

        fp_seed = f"{rid}|{f['resource']}|{f['detail']}".encode("utf-8")
        fingerprint = hashlib.sha256(fp_seed).hexdigest()[:32]

        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
            "message": {"text": f"[{f['severity']}] {f['resource']}: {f['detail']} Remediation: {f['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(f.get("source_file", "config.json"))},
                        "region": {"startLine": max(1, int(f.get("line", 1)))},
                    },
                    "logicalLocations": [
                        {
                            "fullyQualifiedName": f["resource"],
                            "kind": f.get("plane", "resource"),
                        }
                    ],
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fingerprint},
            "properties": {
                "severity": f["severity"],
                "cwe": f["cwe"],
                "compliance": f.get("compliance", []),
                "plane": f.get("plane", "unified"),
                "sku": f.get("sku", SUITE_SKU),
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": SUITE_NAME,
                        "semanticVersion": SUITE_VERSION,
                        "informationUri": "https://quantongmaster.example/LS-100",
                        "properties": {
                            "sku": SUITE_SKU,
                            "bundled_skus": [cf_mod.TOOL_SKU, snwk_mod.TOOL_SKU, msg_mod.TOOL_SKU],
                            "bundled_tools": [cf_mod.TOOL_ID, snwk_mod.TOOL_ID, msg_mod.TOOL_ID],
                        },
                        "rules": [rule_defs[k] for k in sorted(rule_defs.keys())],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "exitCode": exit_code,
                    }
                ],
                "results": results,
            }
        ],
    }


def run_unified_audit(
    edge_config: dict[str, Any] | None = None,
    warehouse_config: dict[str, Any] | None = None,
    messaging_config: dict[str, Any] | None = None,
    edge_source: str = "cloudflare.json",
    warehouse_source: str = "snowflake.json",
    messaging_source: str = "kafka_redis.json",
    fail_on: str = "HIGH",
) -> dict[str, Any]:
    edge_findings: list[dict[str, Any]] = []
    warehouse_findings: list[dict[str, Any]] = []
    messaging_findings: list[dict[str, Any]] = []

    if edge_config is not None:
        res = cf_mod.audit_config(edge_config)
        for f in res["findings"]:
            f_copy = dict(f)
            f_copy["plane"] = "edge"
            f_copy["source_file"] = edge_source
            edge_findings.append(f_copy)

    if warehouse_config is not None:
        res = snwk_mod.audit_config(warehouse_config)
        for f in res["findings"]:
            f_copy = dict(f)
            f_copy["plane"] = "warehouse"
            f_copy["source_file"] = warehouse_source
            warehouse_findings.append(f_copy)

    if messaging_config is not None:
        res = msg_mod.audit_config(messaging_config)
        for f in res["findings"]:
            f_copy = dict(f)
            f_copy["plane"] = "messaging"
            f_copy["source_file"] = messaging_source
            messaging_findings.append(f_copy)

    corr_objs = correlate_kill_chains(edge_findings, warehouse_findings, messaging_findings)
    corr_findings = [c.to_dict() for c in corr_objs]

    all_findings = edge_findings + warehouse_findings + messaging_findings + corr_findings
    risk_score, grade = calculate_posture_score_and_grade(all_findings)
    counts = {sev: sum(1 for f in all_findings if f["severity"] == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    compliance_scorecard = build_compliance_scorecard(all_findings)

    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    gate_blocked = threshold > 0 and any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in all_findings)
    exit_code = 2 if gate_blocked else 0
    sarif_doc = generate_sarif_210(all_findings, exit_code=exit_code)

    return {
        "suite": SUITE_NAME,
        "sku": SUITE_SKU,
        "enterprise_price": SUITE_PRICE,
        "version": SUITE_VERSION,
        "bundled_modules": {
            "edge": {"sku": cf_mod.TOOL_SKU, "tool_id": cf_mod.TOOL_ID, "name": cf_mod.TOOL_NAME},
            "warehouse": {"sku": snwk_mod.TOOL_SKU, "tool_id": snwk_mod.TOOL_ID, "name": snwk_mod.TOOL_NAME},
            "messaging": {"sku": msg_mod.TOOL_SKU, "tool_id": msg_mod.TOOL_ID, "name": msg_mod.TOOL_NAME},
        },
        "risk_score": risk_score,
        "posture_grade": grade,
        "gate_decision": "BLOCKED" if gate_blocked else "PASSED",
        "exit_code": exit_code,
        "fail_on": fail_on.upper(),
        "finding_counts": {
            "total": len(all_findings),
            "edge": len(edge_findings),
            "warehouse": len(warehouse_findings),
            "messaging": len(messaging_findings),
            "correlation": len(corr_findings),
            "by_severity": counts,
        },
        "compliance_scorecard": compliance_scorecard,
        "findings": all_findings,
        "sarif": sarif_doc,
    }


def _load_edge_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    return cf_mod.parse_terraform_hcl(raw) if p.suffix.lower() == ".tf" else json.loads(raw)


def _load_warehouse_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    return snwk_mod.parse_snowflake_ddl(raw) if p.suffix.lower() == ".sql" else json.loads(raw)


def _load_messaging_file(path: str | Path, acl_path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    suf = p.suffix.lower()
    if suf == ".conf":
        r_cfg = msg_mod.parse_redis_conf_text(raw)
        if acl_path:
            r_cfg["acl_users"] = msg_mod.parse_redis_acl_text(Path(acl_path).read_text(encoding="utf-8"))
        return {"redis": r_cfg}
    if suf == ".properties":
        return {"kafka": msg_mod.parse_kafka_properties_text(raw)}
    return json.loads(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{SUITE_NAME} ({SUITE_SKU})")
    parser.add_argument("--cf-config", help="Cloudflare JSON snapshot or Terraform .tf file")
    parser.add_argument("--snowflake-config", help="Snowflake JSON catalog snapshot or .sql DDL file")
    parser.add_argument("--msg-config", help="Kafka/Redis JSON snapshot, redis.conf, or server.properties file")
    parser.add_argument("--redis-acl", help="Optional companion Redis users.acl file")
    parser.add_argument("--sarif", help="Output path for OASIS SARIF 2.1.0 JSON report")
    parser.add_argument("--json-out", help="Output path for unified JSON summary report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity that blocks the CI/CD gate with exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    if not any([args.cf_config, args.snowflake_config, args.msg_config]):
        parser.error("Provide at least one of --cf-config, --snowflake-config, or --msg-config.")

    edge_cfg = _load_edge_file(args.cf_config) if args.cf_config else None
    wh_cfg = _load_warehouse_file(args.snowflake_config) if args.snowflake_config else None
    msg_cfg = _load_messaging_file(args.msg_config, acl_path=args.redis_acl) if args.msg_config else None

    result = run_unified_audit(
        edge_config=edge_cfg,
        warehouse_config=wh_cfg,
        messaging_config=msg_cfg,
        edge_source=args.cf_config or "cloudflare.json",
        warehouse_source=args.snowflake_config or "snowflake.json",
        messaging_source=args.msg_config or "kafka_redis.json",
        fail_on=args.fail_on,
    )

    if args.sarif:
        Path(args.sarif).write_text(json.dumps(result["sarif"], indent=2) + "\n", encoding="utf-8")

    summary = {k: v for k, v in result.items() if k != "sarif"}
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    elif not args.sarif:
        print(json.dumps(summary, indent=2))

    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
