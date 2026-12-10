#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified Cross-Layer TLS/mTLS/DNSSEC Correlation & OASIS SARIF 2.1.0 CI Gate
(Book129 / LS-61 + LS-62 / tool_101 + tool_102).
Implements cross-boundary correlation rules XBND-001 through XBND-003 and deterministic
exit codes: 0 (clean / low only), 1 (MEDIUM/HIGH), 2 (CRITICAL).
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, List, Optional, Tuple

from dnssec_zone_auditor import audit_dnssec_zone
from mtls_spiffe_auditor import audit_mtls_mesh
from x509_tls_auditor import AuditFinding, audit_tls_endpoint

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def correlate_cross_layer(
    tls_configs: List[Dict[str, Any]],
    mtls_policies: List[Dict[str, Any]],
    dns_zones: List[Dict[str, Any]],
    findings: List[AuditFinding],
) -> List[AuditFinding]:
    """Detect compound multi-layer attack chains (XBND-001..XBND-003)."""
    xbnd: List[AuditFinding] = []
    rule_ids_by_target: Dict[str, set] = {}
    for f in findings:
        rule_ids_by_target.setdefault(f.target, set()).add(f.rule_id)

    # XBND-001: Unsigned DNSSEC zone + missing CAA + TLS endpoint in same domain -> BGP/DNS hijacked CA issuance risk
    unsigned_zones = {
        z["zone_name"].lower().rstrip(".")
        for z in dns_zones
        if not z.get("dnssec_enabled", False) or not z.get("caa_records", [])
    }
    for cfg in tls_configs:
        ep = str(cfg.get("endpoint", "")).lower()
        for uz in unsigned_zones:
            if ep == uz or ep.endswith("." + uz):
                if not cfg.get("ct_sct_count") or int(cfg.get("ct_sct_count", 0)) < 2 or "TLS-014" in rule_ids_by_target.get(cfg.get("endpoint", ""), set()):
                    xbnd.append(AuditFinding(
                        rule_id="XBND-001", severity="CRITICAL", domain="XBND", target=f"{ep}<->{uz}",
                        message="Compound DNS/PKI hijacking chain: unsigned/unrestricted DNS zone combined with weak HSTS/CT on TLS endpoint.",
                        remediation="Enable DNSSEC + CAA on authoritative zone AND enforce HSTS preload + >=2 CT SCTs on edge TLS.",
                        evidence={"endpoint": ep, "zone": uz},
                    ))

    # XBND-002: DANE TLSA 3-1-1 SPKI fingerprint mismatch against deployed TLS leaf SPKI SHA-256
    zone_tlsa_pins: Dict[str, List[str]] = {}
    for z in dns_zones:
        zn = str(z.get("zone_name", "")).lower().rstrip(".")
        for rec in z.get("tlsa_records", []) or []:
            if int(rec.get("usage", -1)) == 3 and int(rec.get("selector", -1)) == 1 and int(rec.get("matching_type", -1)) == 1:
                zone_tlsa_pins.setdefault(zn, []).append(str(rec.get("cert_data_hex", "")).lower())

    for cfg in tls_configs:
        ep = str(cfg.get("endpoint", "")).lower().rstrip(".")
        spki = str((cfg.get("cert") or {}).get("spki_sha256", "")).lower()
        if spki:
            for zn, pins in zone_tlsa_pins.items():
                if (ep == zn or ep.endswith("." + zn)) and spki not in pins:
                    xbnd.append(AuditFinding(
                        rule_id="XBND-002", severity="CRITICAL", domain="XBND", target=f"{ep}<->{zn}",
                        message="DANE TLSA (3 1 1) SPKI SHA-256 record does not match the active TLS leaf SPKI fingerprint.",
                        remediation="Synchronize TLSA 3 1 1 record rollover before rotating TLS leaf keys to prevent DANE hard-fail.",
                        evidence={"endpoint_spki": spki[:16], "published_tlsa_prefixes": [p[:16] for p in pins]},
                    ))

    # XBND-003: Permissive mTLS mesh combined with unsanitized XFCC or federated trust auto-allow
    for mp in mtls_policies:
        mesh = str(mp.get("mesh_name", "default-mesh"))
        m_rules = rule_ids_by_target.get(mesh, set())
        if ("MTLS-001" in m_rules or "MTLS-002" in m_rules) and ("MTLS-014" in m_rules or "MTLS-009" in m_rules):
            xbnd.append(AuditFinding(
                rule_id="XBND-003", severity="CRITICAL", domain="XBND", target=mesh,
                message="Compound lateral-movement chain: non-STRICT mTLS paired with XFCC spoofing or federated wildcard trust.",
                remediation="Enforce STRICT mTLS, strip untrusted XFCC headers at ingress, and lock federated SPIFFE allowlists.",
                evidence={"triggered_rules": sorted(m_rules)},
            ))

    return xbnd


def findings_to_sarif(findings: List[AuditFinding], tool_version: str = "1.0.0") -> Dict[str, Any]:
    """Export findings to a schema-compliant OASIS SARIF 2.1.0 document."""
    seen_rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in seen_rules:
            seen_rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f"{f.domain}_{f.rule_id.replace('-', '_')}",
                "shortDescription": {"text": f"{f.domain} security rule {f.rule_id}"},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(f.severity, "warning")},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
            "message": {"text": f"{f.message} | Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.target},
                }
            }],
            "properties": {"severity": f.severity, "domain": f.domain, "evidence": f.evidence},
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "LaabeStudio-TLS-mTLS-DNSSEC-Auditor",
                    "version": tool_version,
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": list(seen_rules.values()),
                }
            },
            "results": results,
        }],
    }


def evaluate_bundle(
    bundle: Dict[str, Any],
    now: Optional[datetime.datetime] = None,
) -> Tuple[int, List[AuditFinding], Dict[str, Any]]:
    """Run full TLS + mTLS + DNSSEC + Cross-Layer audit and return (exit_code, findings, sarif)."""
    tls_configs = bundle.get("tls_endpoints", []) or []
    mtls_policies = bundle.get("mtls_meshes", []) or []
    dns_zones = bundle.get("dnssec_zones", []) or []

    all_findings: List[AuditFinding] = []
    for cfg in tls_configs:
        all_findings.extend(audit_tls_endpoint(cfg, now=now))
    for mp in mtls_policies:
        all_findings.extend(audit_mtls_mesh(mp))
    for zn in dns_zones:
        all_findings.extend(audit_dnssec_zone(zn, now=now))
    all_findings.extend(correlate_cross_layer(tls_configs, mtls_policies, dns_zones, all_findings))

    severities = {f.severity for f in all_findings}
    if "CRITICAL" in severities:
        exit_code = 2
    elif "HIGH" in severities or "MEDIUM" in severities:
        exit_code = 1
    else:
        exit_code = 0

    return exit_code, all_findings, findings_to_sarif(all_findings)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python3 -B unified_tls_dnssec_sarif_gate.py <bundle.json>")
        sys.exit(2)
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
    code, _, sarif = evaluate_bundle(data)
    print(json.dumps(sarif, indent=2))
    sys.exit(code)
