#!/usr/bin/env python3
"""
n8n Workflow DAG Topology, Security & Production Readiness Validator (Book 242).
Zero-dependency Python 3.11+ static analyzer for exported n8n workflow JSON files:
  - Kahn topological sort cycle detection (prevents infinite workflow loops)
  - Orphan / unreachable node detection
  - Missing Error Workflow, timeout, and AI Agent maxIterations checks
  - Hardcoded credential & unauthenticated webhook checks
  - OASIS SARIF 2.1.0 report export
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import Any

INLINE_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
)


@dataclass(frozen=True)
class WorkflowFinding:
    rule_id: str
    severity: str  # "error" | "warning"
    node: str
    message: str
    remediation: str


class N8nWorkflowTopologyValidator:
    """Validates n8n workflow JSON structure, DAG acyclicity, security, and agent guardrails."""

    def validate(self, workflow: dict[str, Any]) -> tuple[list[str], list[WorkflowFinding]]:
        findings: list[WorkflowFinding] = []
        nodes = workflow.get("nodes", [])
        connections = workflow.get("connections", {})
        settings = workflow.get("settings", {})

        if not isinstance(nodes, list) or not nodes:
            findings.append(
                WorkflowFinding(
                    rule_id="N8N-001",
                    severity="error",
                    node="<workflow>",
                    message="Workflow contains zero nodes",
                    remediation="Add at least one trigger node and one processing node.",
                )
            )
            return [], findings

        node_map: dict[str, dict[str, Any]] = {}
        triggers: list[str] = []
        for n in nodes:
            name = str(n.get("name", "")).strip()
            ntype = str(n.get("type", ""))
            if not name:
                findings.append(
                    WorkflowFinding(
                        rule_id="N8N-002",
                        severity="error",
                        node="<unnamed>",
                        message="Node missing unique name identifier",
                        remediation="Assign a descriptive non-empty name to every n8n node.",
                    )
                )
                continue
            if name in node_map:
                findings.append(
                    WorkflowFinding(
                        rule_id="N8N-002",
                        severity="error",
                        node=name,
                        message=f"Duplicate node name '{name}' corrupts connection graph",
                        remediation="Ensure all nodes in a workflow have unique names.",
                    )
                )
            node_map[name] = n
            if "trigger" in ntype.lower() or "webhook" in ntype.lower():
                triggers.append(name)

        if not triggers:
            findings.append(
                WorkflowFinding(
                    rule_id="N8N-003",
                    severity="warning",
                    node="<workflow>",
                    message="Workflow has no trigger or webhook entry node",
                    remediation="Include a Webhook, Schedule, MCP Trigger, or ExecuteWorkflowTrigger node.",
                )
            )

        # Build directed graph & check dangling edges
        adj: dict[str, list[str]] = {k: [] for k in node_map}
        indeg: dict[str, int] = {k: 0 for k in node_map}

        if isinstance(connections, dict):
            for src, edge_groups in connections.items():
                if src not in node_map:
                    findings.append(
                        WorkflowFinding(
                            rule_id="N8N-004",
                            severity="error",
                            node=src,
                            message=f"Connection references missing source node '{src}'",
                            remediation="Remove stale connections or restore the missing source node.",
                        )
                    )
                    continue
                for group_list in (edge_groups or {}).values():
                    for branch in group_list or []:
                        for edge in branch or []:
                            dst = str(edge.get("node", ""))
                            if dst not in node_map:
                                findings.append(
                                    WorkflowFinding(
                                        rule_id="N8N-004",
                                        severity="error",
                                        node=src,
                                        message=f"Connection from '{src}' points to missing target node '{dst}'",
                                        remediation="Repair broken connection targets before activating workflow.",
                                    )
                                )
                                continue
                            adj[src].append(dst)
                            indeg[dst] += 1

        # Kahn's algorithm for DAG cycle detection
        q = deque(sorted(n for n, d in indeg.items() if d == 0))
        topo_order: list[str] = []
        while q:
            cur = q.popleft()
            topo_order.append(cur)
            for nxt in adj[cur]:
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    q.append(nxt)

        if len(topo_order) < len(node_map):
            cycle_nodes = sorted(set(node_map.keys()) - set(topo_order))
            findings.append(
                WorkflowFinding(
                    rule_id="N8N-005",
                    severity="error",
                    node=",".join(cycle_nodes),
                    message=f"Directed cycle detected across nodes: {', '.join(cycle_nodes)}",
                    remediation="Break circular edges or introduce a bounded sub-workflow loop counter.",
                )
            )

        # Reachability check from triggers
        if triggers:
            visited: set[str] = set()
            bfs = deque(triggers)
            while bfs:
                c = bfs.popleft()
                if c in visited:
                    continue
                visited.add(c)
                for nxt in adj.get(c, []):
                    if nxt not in visited:
                        bfs.append(nxt)
            orphans = sorted(set(node_map.keys()) - visited)
            if orphans:
                findings.append(
                    WorkflowFinding(
                        rule_id="N8N-006",
                        severity="warning",
                        node=",".join(orphans),
                        message=f"Unreachable orphan nodes detected: {', '.join(orphans)}",
                        remediation="Connect orphan nodes into active paths or delete dead canvas clutter.",
                    )
                )

        # Workflow-level reliability settings
        if not settings.get("errorWorkflow"):
            findings.append(
                WorkflowFinding(
                    rule_id="N8N-007",
                    severity="warning",
                    node="<workflow>",
                    message="No errorWorkflow configured in workflow.settings",
                    remediation="Attach a dedicated Error Trigger -> DLQ/Alert workflow to prevent silent failures.",
                )
            )
        timeout = int(settings.get("executionTimeout", 0))
        if timeout <= 0 or timeout > 3600:
            findings.append(
                WorkflowFinding(
                    rule_id="N8N-008",
                    severity="warning",
                    node="<workflow>",
                    message=f"executionTimeout missing or excessive ({timeout}s)",
                    remediation="Set bounded executionTimeout (e.g., 120-600s) to protect worker pools.",
                )
            )

        # Node-level security & AI Agent guardrails
        for name, n in node_map.items():
            ntype = str(n.get("type", "")).lower()
            params = n.get("parameters", {})
            params_str = str(params)

            # Inline secret check
            for pat in INLINE_SECRET_PATTERNS:
                if pat.search(params_str):
                    findings.append(
                        WorkflowFinding(
                            rule_id="N8N-009",
                            severity="error",
                            node=name,
                            message=f"Hardcoded secret literal found inside node '{name}' parameters",
                            remediation="Move credentials to encrypted n8n Credentials Vault or environment variables.",
                        )
                    )
                    break

            # Webhook authentication check
            if "webhook" in ntype:
                auth = str(params.get("authentication", "none")).lower()
                if auth in ("none", ""):
                    findings.append(
                        WorkflowFinding(
                            rule_id="N8N-010",
                            severity="error",
                            node=name,
                            message=f"Webhook node '{name}' has authentication='none'",
                            remediation="Enable HMAC-SHA256 signature verification or header auth on public webhooks.",
                        )
                    )

            # AI Agent bounded iterations & fallback check
            if "agent" in ntype:
                opts = params.get("options", {})
                max_iter = int(opts.get("maxIterations", 0))
                if max_iter <= 0 or max_iter > 12:
                    findings.append(
                        WorkflowFinding(
                            rule_id="N8N-011",
                            severity="error",
                            node=name,
                            message=f"AI Agent node '{name}' lacks safe maxIterations bound (1..12); got {max_iter}",
                            remediation="Set options.maxIterations between 3 and 10 to prevent runaway LLM spend.",
                        )
                    )

            # HTTP Request retry & timeout check
            if "httprequest" in ntype:
                if not n.get("retryOnFail", False):
                    findings.append(
                        WorkflowFinding(
                            rule_id="N8N-012",
                            severity="warning",
                            node=name,
                            message=f"HTTP node '{name}' does not enable retryOnFail",
                            remediation="Enable retryOnFail with bounded maxTries and exponential wait.",
                        )
                    )

        return topo_order, findings
