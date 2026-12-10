"""Multi-account CloudTrail incident timeline reconstructor and blast-radius analyzer.

Tracks cross-account sts:AssumeRole and sts:GetFederationToken pivot chains via
principal ARNs and issued temporary accessKeyIds, maps events into high-level
Kill-Chain stages, computes blast radius and risk score (0-100), and exports
JSON and Markdown investigation briefings. Zero third-party dependencies.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
import hashlib
import json
import re
from typing import Any, Optional

from cloudtrail_normalizer import NormalizedEvent
from detection_rule_engine import DetectionFinding

KILL_CHAIN_ORDER: tuple[str, ...] = (
    "Initial Access",
    "Discovery",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
)

_ARN_ACCOUNT_RE = re.compile(r"^arn:aws(?:-[a-z]+)?:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")

_EVENT_STAGE_FALLBACK: dict[str, str] = {
    "ConsoleLogin": "Initial Access",
    "GetCallerIdentity": "Discovery",
    "ListUsers": "Discovery",
    "ListRoles": "Discovery",
    "ListBuckets": "Discovery",
    "DescribeInstances": "Discovery",
    "GetAccountAuthorizationDetails": "Discovery",
    "CreateAccessKey": "Persistence",
    "CreateLoginProfile": "Persistence",
    "AttachUserPolicy": "Privilege Escalation",
    "AttachRolePolicy": "Privilege Escalation",
    "PutUserPolicy": "Privilege Escalation",
    "PutRolePolicy": "Privilege Escalation",
    "UpdateAssumeRolePolicy": "Privilege Escalation",
    "StopLogging": "Defense Evasion",
    "DeleteTrail": "Defense Evasion",
    "UpdateTrail": "Defense Evasion",
    "DeleteDetector": "Defense Evasion",
    "DisableSecurityHub": "Defense Evasion",
    "GetSecretValue": "Credential Access",
    "AssumeRole": "Lateral Movement",
    "GetFederationToken": "Lateral Movement",
    "SendCommand": "Execution",
    "GetObject": "Collection",
    "PutBucketPolicy": "Exfiltration",
    "ModifySnapshotAttribute": "Exfiltration",
    "ScheduleKeyDeletion": "Impact",
    "DisableKey": "Impact",
}


def extract_account_from_arn(arn: str) -> str:
    """Extract a 12-digit AWS account ID from an ARN if present."""
    if not arn:
        return ""
    match = _ARN_ACCOUNT_RE.match(arn.strip())
    return match.group(1) if match else ""


@dataclass(slots=True)
class IdentityPivotEdge:
    """Directed edge representing a temporary credential or cross-account pivot."""

    event_time: str
    event_id: str
    event_name: str
    source_principal: str
    source_account: str
    target_principal: str
    target_account: str
    issued_access_key_id: str = ""
    session_name: str = ""
    cross_account: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IdentityPivotGraph:
    """Directed graph of STS identity pivots across one or more AWS accounts."""

    nodes: list[str] = field(default_factory=list)
    edges: list[IdentityPivotEdge] = field(default_factory=list)
    access_key_lineage: dict[str, str] = field(default_factory=dict)

    def cross_account_edges(self) -> list[IdentityPivotEdge]:
        return [edge for edge in self.edges if edge.cross_account]

    def chains(self) -> list[list[str]]:
        """Reconstruct root-to-leaf pivot chains across the directed identity graph."""
        if not self.edges:
            return []
        adj: dict[str, list[str]] = defaultdict(list)
        in_degree: dict[str, int] = defaultdict(int)
        all_nodes: set[str] = set()
        for edge in self.edges:
            if edge.source_principal and edge.target_principal:
                adj[edge.source_principal].append(edge.target_principal)
                in_degree[edge.target_principal] += 1
                all_nodes.add(edge.source_principal)
                all_nodes.add(edge.target_principal)

        roots = sorted(n for n in all_nodes if in_degree[n] == 0)
        if not roots:
            roots = sorted(all_nodes)[:1]

        discovered: list[list[str]] = []

        def dfs(node: str, path: list[str], visited: set[str]) -> None:
            neighbors = [n for n in adj.get(node, []) if n not in visited]
            if not neighbors:
                if len(path) >= 2:
                    discovered.append(list(path))
                return
            for nxt in neighbors:
                visited.add(nxt)
                path.append(nxt)
                dfs(nxt, path, visited)
                path.pop()
                visited.remove(nxt)

        for root in roots:
            dfs(root, [root], {root})

        # Deduplicate while preserving order
        unique: list[list[str]] = []
        seen: set[tuple[str, ...]] = set()
        for ch in discovered:
            key = tuple(ch)
            if key not in seen:
                seen.add(key)
                unique.append(ch)
        return unique

    def max_hop_depth(self) -> int:
        chains = self.chains()
        if not chains:
            return 0
        return max(len(c) - 1 for c in chains)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "cross_account_hop_count": len(self.cross_account_edges()),
            "max_hop_depth": self.max_hop_depth(),
            "nodes": list(self.nodes),
            "edges": [edge.to_dict() for edge in self.edges],
            "chains": self.chains(),
        }


@dataclass(slots=True)
class TimelineEntry:
    """Single chronological milestone in an attack timeline."""

    event_time: str
    event_id: str
    account_id: str
    aws_region: str
    principal_arn: str
    event_source: str
    event_name: str
    source_ip: str
    kill_chain_stage: str
    severity: str = "info"
    finding_ids: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BlastRadiusSummary:
    """Quantified operational impact across accounts, regions, sessions, and resources."""

    accounts_affected: list[str]
    regions_affected: list[str]
    high_risk_resources: list[str]
    active_sessions: int
    cross_account_pivots: int
    risk_score: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AttackTimeline:
    """Reconstructed multi-account incident storyline with pivot graph and blast radius."""

    incident_id: str
    start_time: str
    end_time: str
    total_events: int
    total_findings: int
    stages_observed: list[str]
    entries: list[TimelineEntry]
    pivot_graph: IdentityPivotGraph
    blast_radius: BlastRadiusSummary
    findings: list[DetectionFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "total_events": self.total_events,
            "total_findings": self.total_findings,
            "stages_observed": list(self.stages_observed),
            "blast_radius": self.blast_radius.to_dict(),
            "pivot_graph": self.pivot_graph.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        """Render a concise, structured Markdown investigation briefing."""
        lines: list[str] = [
            f"# CloudTrail Incident Investigation Briefing (`{self.incident_id}`)",
            "",
            "## Executive Summary",
            f"- **Time Window (UTC):** `{self.start_time}` -> `{self.end_time}`",
            f"- **Composite Risk Score:** `{self.blast_radius.risk_score}/100`",
            f"- **Events / Active Findings:** `{self.total_events}` events / `{self.total_findings}` findings",
            f"- **Accounts Affected ({len(self.blast_radius.accounts_affected)}):** "
            + (", ".join(f"`{a}`" for a in self.blast_radius.accounts_affected) or "None"),
            f"- **Regions Affected ({len(self.blast_radius.regions_affected)}):** "
            + (", ".join(f"`{r}`" for r in self.blast_radius.regions_affected) or "None"),
            f"- **Active Sessions:** `{self.blast_radius.active_sessions}`",
            f"- **Cross-Account Pivots:** `{self.blast_radius.cross_account_pivots}`",
            f"- **Kill-Chain Stages:** " + (" -> ".join(self.stages_observed) if self.stages_observed else "None"),
            "",
        ]

        chains = self.pivot_graph.chains()
        lines.append("## Identity Pivot Graph")
        if chains:
            for idx, chain in enumerate(chains, start=1):
                lines.append(f"{idx}. " + " -> ".join(f"`{node}`" for node in chain))
        else:
            lines.append("- No STS role-chaining pivots observed.")
        lines.append("")

        lines.append("## High-Risk Resources Touched")
        if self.blast_radius.high_risk_resources:
            for res in self.blast_radius.high_risk_resources:
                lines.append(f"- `{res}`")
        else:
            lines.append("- None recorded.")
        lines.append("")

        lines.append("## Chronological Timeline")
        lines.append("| UTC Time | Stage | Severity | Account | Event | Principal | Rules |")
        lines.append("|---|---|---|---|---|---|---|")
        for entry in self.entries:
            rules_str = ", ".join(entry.rule_ids) if entry.rule_ids else "-"
            lines.append(
                f"| `{entry.event_time}` | {entry.kill_chain_stage} | {entry.severity.upper()} | "
                f"`{entry.account_id}` | `{entry.event_name}` | `{entry.principal_arn}` | `{rules_str}` |"
            )
        lines.append("")
        return "\n".join(lines)


def _extract_high_risk_resources(event: NormalizedEvent) -> set[str]:
    resources: set[str] = set()
    for item in event.resources:
        if isinstance(item, dict) and item.get("ARN"):
            resources.add(str(item["ARN"]))
    rp = event.request_parameters
    for key in (
        "roleArn",
        "policyArn",
        "keyId",
        "secretId",
        "snapshotId",
        "groupId",
        "functionName",
        "bucketName",
        "name",
        "detectorId",
        "trailName",
        "userName",
        "roleName",
    ):
        val = rp.get(key)
        if isinstance(val, str) and val.strip():
            prefix = f"{event.event_source.split('.')[0]}:" if not val.startswith("arn:") else ""
            resources.add(f"{prefix}{val.strip()}")
    return resources


def _severity_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(sev.lower(), 0)


class TimelineReconstructor:
    """Correlates CloudTrail events and findings into a multi-account attack timeline."""

    def __init__(self, include_context_events: bool = True) -> None:
        self.include_context_events = include_context_events

    def _build_pivot_graph(self, events: list[NormalizedEvent]) -> IdentityPivotGraph:
        ordered = sorted(events, key=lambda e: (e.event_timestamp, e.event_id))
        edges: list[IdentityPivotEdge] = []
        nodes_set: set[str] = set()
        key_to_target: dict[str, str] = {}

        for ev in ordered:
            if ev.event_source != "sts.amazonaws.com" or ev.error_code:
                continue
            if ev.event_name not in {
                "AssumeRole",
                "AssumeRoleWithWebIdentity",
                "AssumeRoleWithSAML",
                "GetFederationToken",
            }:
                continue

            # Resolve caller identity: if caller used a previously issued temporary accessKeyId,
            # link directly from that role node to keep multi-hop chains connected.
            source_node = (
                key_to_target.get(ev.access_key_id)
                or ev.session_issuer_arn
                or ev.principal_arn
                or ev.principal_name
            )
            source_acct = extract_account_from_arn(source_node) or ev.principal_account_id or ev.recipient_account_id

            if ev.event_name == "GetFederationToken":
                fed_name = str(ev.request_parameters.get("name", "federated-session"))
                target_node = f"arn:aws:sts::{ev.recipient_account_id}:federated-user/{fed_name}"
                session_name = fed_name
            else:
                target_node = str(ev.request_parameters.get("roleArn", "") or "").strip()
                session_name = str(ev.request_parameters.get("roleSessionName", "") or "").strip()
                if not target_node:
                    assumed = ev.response_elements.get("assumedRoleUser")
                    if isinstance(assumed, dict):
                        target_node = str(assumed.get("arn", "") or "").strip()

            if not target_node:
                continue

            target_acct = extract_account_from_arn(target_node) or ev.recipient_account_id
            creds = ev.response_elements.get("credentials")
            issued_key = str(creds.get("accessKeyId", "") or "").strip() if isinstance(creds, dict) else ""

            cross_acct = bool(source_acct and target_acct and source_acct != target_acct)
            edge = IdentityPivotEdge(
                event_time=ev.event_time,
                event_id=ev.event_id,
                event_name=ev.event_name,
                source_principal=source_node,
                source_account=source_acct,
                target_principal=target_node,
                target_account=target_acct,
                issued_access_key_id=issued_key,
                session_name=session_name,
                cross_account=cross_acct,
            )
            edges.append(edge)
            nodes_set.add(source_node)
            nodes_set.add(target_node)
            if issued_key:
                key_to_target[issued_key] = target_node

        return IdentityPivotGraph(
            nodes=sorted(nodes_set),
            edges=edges,
            access_key_lineage=key_to_target,
        )

    def _resolve_stage(self, event: NormalizedEvent, matched_findings: list[DetectionFinding]) -> str:
        for f in matched_findings:
            for tactic in f.mitre_tactics:
                if tactic in KILL_CHAIN_ORDER:
                    return tactic
        return _EVENT_STAGE_FALLBACK.get(event.event_name, "Discovery")

    def reconstruct(
        self,
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
    ) -> AttackTimeline:
        """Build a chronological multi-account attack storyline and compute blast radius."""
        ordered = sorted(events, key=lambda e: (e.event_timestamp, e.event_id))
        active_findings = [f for f in findings if not f.suppressed]
        pivot_graph = self._build_pivot_graph(ordered)

        findings_by_event: dict[str, list[DetectionFinding]] = defaultdict(list)
        for finding in active_findings:
            for eid in finding.matched_event_ids:
                findings_by_event[eid].append(finding)

        entries: list[TimelineEntry] = []
        accounts: set[str] = set()
        regions: set[str] = set()
        sessions: set[str] = set()
        high_risk_resources: set[str] = set()
        stage_set: set[str] = set()

        for ev in ordered:
            ev_findings = findings_by_event.get(ev.event_id, [])
            is_pivot = ev.event_source == "sts.amazonaws.com" and ev.event_name in {
                "AssumeRole",
                "GetFederationToken",
                "AssumeRoleWithWebIdentity",
                "AssumeRoleWithSAML",
            }
            if not self.include_context_events and not ev_findings and not is_pivot:
                continue

            stage = self._resolve_stage(ev, ev_findings)
            top_sev = "info"
            if ev_findings:
                top_sev = max((f.severity for f in ev_findings), key=_severity_rank)
                stage_set.add(stage)
                high_risk_resources.update(_extract_high_risk_resources(ev))
            elif is_pivot:
                stage_set.add("Lateral Movement")
                high_risk_resources.update(_extract_high_risk_resources(ev))

            if ev.recipient_account_id:
                accounts.add(ev.recipient_account_id)
            if ev.principal_account_id:
                accounts.add(ev.principal_account_id)
            if ev.aws_region:
                regions.add(ev.aws_region)
            session_token = ev.access_key_id or ev.session_issuer_arn or ev.principal_arn
            if session_token:
                sessions.add(session_token)

            summary = (
                "; ".join(f.title for f in ev_findings)
                if ev_findings
                else f"{ev.event_source}:{ev.event_name}"
            )
            entries.append(
                TimelineEntry(
                    event_time=ev.event_time,
                    event_id=ev.event_id,
                    account_id=ev.recipient_account_id,
                    aws_region=ev.aws_region,
                    principal_arn=ev.principal_arn or ev.principal_name,
                    event_source=ev.event_source,
                    event_name=ev.event_name,
                    source_ip=ev.source_ip,
                    kill_chain_stage=stage,
                    severity=top_sev,
                    finding_ids=[f.finding_id for f in ev_findings],
                    rule_ids=[f.rule_id for f in ev_findings],
                    summary=summary,
                )
            )

        for edge in pivot_graph.edges:
            if edge.source_account:
                accounts.add(edge.source_account)
            if edge.target_account:
                accounts.add(edge.target_account)
            if edge.target_principal:
                high_risk_resources.add(edge.target_principal)

        stages_observed = [s for s in KILL_CHAIN_ORDER if s in stage_set]

        # Composite risk score (0-100)
        max_finding_score = max((f.weighted_score for f in active_findings), default=0.0)
        sev_bonus = sum(
            10 if f.severity == "critical" else 6 if f.severity == "high" else 3
            for f in active_findings[:5]
        )
        spread_bonus = (
            min(15, max(0, len(accounts) - 1) * 7)
            + min(10, len(pivot_graph.cross_account_edges()) * 5)
            + min(15, len(stages_observed) * 3)
        )
        risk_score = min(100, int(round(max_finding_score * 0.55 + sev_bonus * 0.45 + spread_bonus)))
        if not active_findings and not pivot_graph.cross_account_edges():
            risk_score = 0

        start_time = ordered[0].event_time if ordered else ""
        end_time = ordered[-1].event_time if ordered else ""
        seed = f"{start_time}|{end_time}|{','.join(sorted(accounts))}|{len(active_findings)}"
        incident_id = "INC-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10].upper()

        blast = BlastRadiusSummary(
            accounts_affected=sorted(accounts),
            regions_affected=sorted(regions),
            high_risk_resources=sorted(high_risk_resources),
            active_sessions=len(sessions),
            cross_account_pivots=len(pivot_graph.cross_account_edges()),
            risk_score=risk_score,
        )

        return AttackTimeline(
            incident_id=incident_id,
            start_time=start_time,
            end_time=end_time,
            total_events=len(ordered),
            total_findings=len(active_findings),
            stages_observed=stages_observed,
            entries=entries,
            pivot_graph=pivot_graph,
            blast_radius=blast,
            findings=active_findings,
        )
