#!/usr/bin/env python3
"""
proto_rego_ci_gate.py — Unified Offline CI/CD Contract & Policy Gate CLI.
Combines ProtobufWireAuditor (PROTO-001..PROTO-020), OPARegoPolicyAuditor (REGO-001..REGO-020),
and Cross-Layer gRPC-Method-to-Rego Binding Verification into a single SARIF 2.1.0 report
with deterministic 0 / 1 / 2 exit codes.

Companion orchestration gate for Book113 (LS-51 ProtoGate Pro + LS-52 RegoGuard Pro).
Pure Python 3.11+ standard library only.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from opa_rego_policy_auditor import (
    OPARegoPolicyAuditor,
    RegoAuditReport,
    compute_bundle_digest,
    export_rego_sarif,
)
from protobuf_wire_auditor import (
    ProtoAuditReport,
    ProtobufWireAuditor,
    export_proto_sarif,
    parse_proto,
)


@dataclass
class BindingFinding:
    rule_id: str
    severity: str
    grpc_method: str
    detail: str
    remediation: str


@dataclass
class UnifiedProtoRegoReport:
    service_name: str
    proto_reports: List[ProtoAuditReport] = field(default_factory=list)
    rego_reports: List[RegoAuditReport] = field(default_factory=list)
    binding_findings: List[BindingFinding] = field(default_factory=list)
    bundle_digest: str = ""
    overall_score: int = 100
    exit_code: int = 0
    passed: bool = True

    def to_sarif(self) -> Dict[str, Any]:
        runs: List[Dict[str, Any]] = []
        for pr in self.proto_reports:
            runs.extend(export_proto_sarif(pr)["runs"])
        for rr in self.rego_reports:
            runs.extend(export_rego_sarif(rr)["runs"])

        if self.binding_findings:
            lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
            rules: Dict[str, str] = {}
            results: List[Dict[str, Any]] = []
            for bf in self.binding_findings:
                rules[bf.rule_id] = "gRPC-to-OPA Method Binding Violation"
                results.append({
                    "ruleId": bf.rule_id,
                    "level": lvl.get(bf.severity, "error"),
                    "message": {"text": f"{bf.detail} Remediation: {bf.remediation}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": bf.grpc_method},
                            "region": {"startLine": 1},
                        }
                    }],
                })
            runs.append({
                "tool": {
                    "driver": {
                        "name": "ProtoRegoBindingGate",
                        "version": "1.0.0",
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": [{"id": rid, "shortDescription": {"text": desc}} for rid, desc in rules.items()],
                    }
                },
                "results": results,
            })

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": runs,
        }


class UnifiedProtoRegoGate:
    """Air-gapped CI/CD enforcement gate unifying Protobuf wire governance and OPA Rego auditing."""

    def __init__(self, require_airgapped: bool = True) -> None:
        self.proto_auditor = ProtobufWireAuditor()
        self.rego_auditor = OPARegoPolicyAuditor(require_airgapped=require_airgapped)

    def extract_grpc_methods(self, proto_sources: Dict[str, str]) -> Set[str]:
        methods: Set[str] = set()
        for fname, src in proto_sources.items():
            pf = parse_proto(src, filename=fname)
            for svc in pf.services:
                for rpc in svc.rpcs:
                    methods.add(f"/{svc.full_name}/{rpc.name}")
        return methods

    def evaluate(
        self,
        service_name: str,
        proto_files: Optional[Dict[str, str]] = None,
        proto_baseline: Optional[Dict[str, str]] = None,
        rego_files: Optional[Dict[str, str]] = None,
        enforce_method_binding: bool = False,
        policy_data_methods: Optional[Set[str]] = None,
    ) -> UnifiedProtoRegoReport:
        proto_files = proto_files or {}
        proto_baseline = proto_baseline or {}
        rego_files = rego_files or {}

        proto_reports: List[ProtoAuditReport] = []
        for fname, src in sorted(proto_files.items()):
            if fname in proto_baseline:
                proto_reports.append(self.proto_auditor.diff_schemas(proto_baseline[fname], src, filename=fname))
            else:
                proto_reports.append(self.proto_auditor.audit_schema(src, filename=fname))

        rego_reports: List[RegoAuditReport] = []
        for fname, src in sorted(rego_files.items()):
            rego_reports.append(self.rego_auditor.audit_policy(src, filename=fname))

        binding_findings: List[BindingFinding] = []
        if enforce_method_binding and proto_files:
            declared_methods = self.extract_grpc_methods(proto_files)
            combined_rego = "\n".join(rego_files.values())
            bound_methods = set(policy_data_methods or set())
            for m in sorted(declared_methods):
                if m not in bound_methods and m not in combined_rego:
                    binding_findings.append(BindingFinding(
                        rule_id="BIND-001",
                        severity="CRITICAL",
                        grpc_method=m,
                        detail=f"gRPC method `{m}` declared in .proto has no explicit OPA Rego policy binding or RBAC mapping.",
                        remediation=f"Register `{m}` in the OPA bundle method-role matrix and add a unit test covering allow and deny cases.",
                    ))

        scores = [r.score for r in proto_reports] + [r.score for r in rego_reports]
        codes = [0] + [r.exit_code for r in proto_reports] + [r.exit_code for r in rego_reports]
        if binding_findings:
            codes.append(2)
            scores.append(max(0, 100 - 25 * len(binding_findings)))

        bundle_digest = compute_bundle_digest({**proto_files, **rego_files}) if (proto_files or rego_files) else ""
        overall_score = min(scores) if scores else 100
        exit_code = max(codes)

        return UnifiedProtoRegoReport(
            service_name=service_name,
            proto_reports=proto_reports,
            rego_reports=rego_reports,
            binding_findings=binding_findings,
            bundle_digest=bundle_digest,
            overall_score=overall_score,
            exit_code=exit_code,
            passed=(exit_code == 0),
        )


def _load_bundle_file(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("Usage: proto_rego_ci_gate.py <manifest.json>", file=sys.stderr)
        return 2
    try:
        payload = _load_bundle_file(Path(argv[1]))
    except Exception as exc:
        print(f"Failed to load gate manifest: {exc}", file=sys.stderr)
        return 2

    gate = UnifiedProtoRegoGate(require_airgapped=bool(payload.get("require_airgapped", True)))
    rep = gate.evaluate(
        service_name=payload.get("service_name", "grpc-service"),
        proto_files=payload.get("proto_files", {}),
        proto_baseline=payload.get("proto_baseline", {}),
        rego_files=payload.get("rego_files", {}),
        enforce_method_binding=bool(payload.get("enforce_method_binding", False)),
        policy_data_methods=set(payload.get("policy_data_methods", [])),
    )
    print(json.dumps(rep.to_sarif(), indent=2))
    return rep.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
