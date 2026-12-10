#!/usr/bin/env python3
"""
reliability_contract_gate.py — Unified SRE Observability & Contract Evolution CI Gate.
Fuses PromQLCardinalityAuditor (tool_75) and JSONSchema202012Gate (tool_76) into a single
zero-dependency release gate with merged SARIF 2.1.0 reporting and deterministic 0/1/2 exit codes.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from json_schema_2020_12_gate import (
    ContractAuditReport,
    JSONSchema202012Gate,
    JSONSchema202012Validator,
    SchemaViolation,
    export_schema_sarif,
)
from promql_cardinality_auditor import PromAuditReport, PromQLCardinalityAuditor, export_prom_sarif


@dataclass
class ReliabilityGateReport:
    service_name: str
    prom_report: Optional[PromAuditReport] = None
    hygiene_report: Optional[ContractAuditReport] = None
    compat_report: Optional[ContractAuditReport] = None
    instance_violations: List[SchemaViolation] = field(default_factory=list)
    overall_score: int = 100
    exit_code: int = 0
    passed: bool = True

    def to_sarif(self) -> Dict[str, Any]:
        runs = []
        if self.prom_report:
            runs.extend(export_prom_sarif(self.prom_report)["runs"])
        if self.hygiene_report:
            runs.extend(export_schema_sarif(self.hygiene_report)["runs"])
        if self.compat_report:
            runs.extend(export_schema_sarif(self.compat_report)["runs"])
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": runs,
        }


class UnifiedReliabilityContractGate:
    def __init__(self) -> None:
        self.prom = PromQLCardinalityAuditor()
        self.schema_gate = JSONSchema202012Gate()

    def evaluate(
        self,
        service_name: str,
        prometheus_bundle: Optional[Dict[str, Any]] = None,
        new_schema: Optional[Dict[str, Any]] = None,
        old_schema: Optional[Dict[str, Any]] = None,
        sample_payloads: Optional[List[Any]] = None,
    ) -> ReliabilityGateReport:
        prom_rep = self.prom.audit_bundle(prometheus_bundle) if prometheus_bundle is not None else None
        hyg_rep = self.schema_gate.audit_schema_hygiene(new_schema, f"{service_name}.schema.json") if new_schema is not None else None
        comp_rep = (
            self.schema_gate.check_backward_compatibility(old_schema, new_schema, f"{service_name}.evolution")
            if (old_schema is not None and new_schema is not None)
            else None
        )

        violations: List[SchemaViolation] = []
        if new_schema is not None and sample_payloads:
            validator = JSONSchema202012Validator(new_schema)
            for payload in sample_payloads:
                violations.extend(validator.validate(payload))

        scores = []
        codes = [0]
        for rep in (prom_rep, hyg_rep, comp_rep):
            if rep is not None:
                scores.append(rep.score)
                codes.append(rep.exit_code)
        if violations:
            scores.append(max(0, 100 - 25 * len(violations)))
            codes.append(2)

        overall_score = min(scores) if scores else 100
        exit_code = max(codes)
        return ReliabilityGateReport(
            service_name=service_name,
            prom_report=prom_rep,
            hygiene_report=hyg_rep,
            compat_report=comp_rep,
            instance_violations=violations,
            overall_score=overall_score,
            exit_code=exit_code,
            passed=(exit_code == 0),
        )


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("Usage: reliability_contract_gate.py <gate_bundle.json>", file=sys.stderr)
        return 2
    with open(argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
    gate = UnifiedReliabilityContractGate()
    rep = gate.evaluate(
        service_name=data.get("service_name", "service"),
        prometheus_bundle=data.get("prometheus"),
        new_schema=data.get("new_schema"),
        old_schema=data.get("old_schema"),
        sample_payloads=data.get("sample_payloads"),
    )
    print(json.dumps(rep.to_sarif(), indent=2))
    return rep.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
