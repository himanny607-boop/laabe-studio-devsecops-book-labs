#!/usr/bin/env python3
"""
Book291 Companion Lab -- Module 2: Agent Topology DAG Validator, Loop Breakers, Handoff Contracts & Quorum Consensus.

Zero-dependency Python 3.11+ runtime orchestration guardrails:
  - AgentTopologyDAGValidator: Kahn topological sort, cycle detection, max depth & fan-out verification
  - LoopBreakerGovernor: max-turns enforcement, identical-call & ping-pong oscillation detection,
    semantic progress stagnation breaker, wall-clock deadline & circuit-open quarantine
  - HandoffContractValidator: strict typed inter-agent message validation, role allowlists & delegation depth caps
  - ConsensusQuorumEvaluator: multi-agent critic/verifier quorum voting with deterministic split-vote abstention
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any


def _canonical_hash(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AgentTopologyDAGValidator:
    """Validate multi-agent delegation graphs for cycles, depth, reachability, and fan-out caps."""

    def __init__(self, max_depth: int = 4, max_fan_out: int = 8) -> None:
        if max_depth < 1 or max_fan_out < 1:
            raise ValueError("max_depth and max_fan_out must be >= 1")
        self.max_depth = max_depth
        self.max_fan_out = max_fan_out

    def validate(self, root_agent: str, edges: list[tuple[str, str]]) -> dict[str, Any]:
        nodes: set[str] = {root_agent}
        adj: dict[str, list[str]] = defaultdict(list)
        indeg: dict[str, int] = defaultdict(int)
        seen_edges: set[tuple[str, str]] = set()
        self_loops: list[str] = []

        for src, dst in edges:
            nodes.add(src)
            nodes.add(dst)
            if src == dst:
                self_loops.append(src)
            if (src, dst) not in seen_edges:
                seen_edges.add((src, dst))
                adj[src].append(dst)
                indeg[dst] += 1

        for n in nodes:
            indeg.setdefault(n, 0)
            adj.setdefault(n, [])

        # Kahn's algorithm for cycle detection
        q = deque(sorted(n for n in nodes if indeg[n] == 0))
        topo: list[str] = []
        indeg_work = dict(indeg)
        while q:
            u = q.popleft()
            topo.append(u)
            for v in sorted(adj[u]):
                indeg_work[v] -= 1
                if indeg_work[v] == 0:
                    q.append(v)

        has_cycle = len(topo) != len(nodes) or bool(self_loops)
        fan_out_violations = sorted(n for n, ch in adj.items() if len(ch) > self.max_fan_out)

        # Compute longest depth from root if acyclic
        depths: dict[str, int] = {root_agent: 0}
        max_observed_depth = 0
        unreachable: list[str] = []
        if not has_cycle:
            for u in topo:
                if u not in depths:
                    continue
                for v in adj[u]:
                    cand = depths[u] + 1
                    if cand > depths.get(v, -1):
                        depths[v] = cand
                        if cand > max_observed_depth:
                            max_observed_depth = cand
            unreachable = sorted(n for n in nodes if n not in depths)

        depth_exceeded = max_observed_depth > self.max_depth
        valid = (not has_cycle) and (not fan_out_violations) and (not depth_exceeded) and (not unreachable)
        reasons: list[str] = []
        if self_loops:
            reasons.append(f"SELF_LOOP:{','.join(sorted(set(self_loops)))}")
        if has_cycle and not self_loops:
            reasons.append("CYCLE_DETECTED")
        if fan_out_violations:
            reasons.append(f"FAN_OUT_EXCEEDED:{','.join(fan_out_violations)}")
        if depth_exceeded:
            reasons.append(f"MAX_DEPTH_EXCEEDED:{max_observed_depth}>{self.max_depth}")
        if unreachable:
            reasons.append(f"UNREACHABLE_AGENTS:{','.join(unreachable)}")

        return {
            "valid": valid,
            "has_cycle": has_cycle,
            "self_loops": sorted(set(self_loops)),
            "topo_order": topo if not has_cycle else [],
            "max_observed_depth": max_observed_depth,
            "fan_out_violations": fan_out_violations,
            "unreachable": unreachable,
            "reasons": reasons,
        }


@dataclass
class StepEvent:
    turn: int
    agent_id: str
    tool_name: str
    args_hash: str
    progress_hash: str
    timestamp: float


class LoopBreakerGovernor:
    """Deterministic multi-layer loop breaker preventing infinite turns, oscillation, and stagnation."""

    def __init__(
        self,
        max_turns: int = 16,
        duplicate_call_threshold: int = 3,
        ping_pong_window: int = 6,
        stagnation_threshold: int = 4,
        workflow_timeout_seconds: float = 180.0,
    ) -> None:
        if max_turns < 1 or duplicate_call_threshold < 2 or stagnation_threshold < 2:
            raise ValueError("Invalid loop-breaker bounds")
        self.max_turns = max_turns
        self.duplicate_call_threshold = duplicate_call_threshold
        self.ping_pong_window = ping_pong_window
        self.stagnation_threshold = stagnation_threshold
        self.workflow_timeout_seconds = workflow_timeout_seconds
        self.start_ts: float | None = None
        self.events: list[StepEvent] = []
        self.circuit_open: bool = False
        self.trip_reason: str | None = None
        self.call_counts: dict[tuple[str, str, str], int] = defaultdict(int)

    def record_step(
        self,
        agent_id: str,
        tool_name: str,
        args: dict[str, Any],
        progress_state: Any,
        now_ts: float,
    ) -> dict[str, Any]:
        if self.circuit_open:
            return {
                "allowed": False,
                "circuit_open": True,
                "reason": self.trip_reason or "CIRCUIT_ALREADY_OPEN",
                "fallback_action": "safe_halt_or_escalate",
                "turn": len(self.events),
            }

        if self.start_ts is None:
            self.start_ts = now_ts

        elapsed = now_ts - self.start_ts
        if elapsed > self.workflow_timeout_seconds:
            return self._trip(f"WORKFLOW_TIMEOUT:{elapsed:.1f}s>{self.workflow_timeout_seconds:.1f}s")

        next_turn = len(self.events) + 1
        if next_turn > self.max_turns:
            return self._trip(f"MAX_TURNS_EXCEEDED:{next_turn}>{self.max_turns}")

        args_hash = _canonical_hash(args)
        prog_hash = _canonical_hash(progress_state)
        ev = StepEvent(
            turn=next_turn,
            agent_id=agent_id,
            tool_name=tool_name,
            args_hash=args_hash,
            progress_hash=prog_hash,
            timestamp=now_ts,
        )
        self.events.append(ev)

        # 1. Exact duplicate call breaker
        sig = (agent_id, tool_name, args_hash)
        self.call_counts[sig] += 1
        if self.call_counts[sig] >= self.duplicate_call_threshold:
            return self._trip(f"DUPLICATE_TOOL_CALL:{agent_id}:{tool_name}x{self.call_counts[sig]}")

        # 2. A-B-A-B-A-B ping-pong oscillation detector across agents/tools
        if len(self.events) >= self.ping_pong_window:
            tail = [(e.agent_id, e.tool_name) for e in self.events[-self.ping_pong_window :]]
            if len(set(tail)) == 2 and all(tail[i] == tail[i % 2] for i in range(len(tail))):
                return self._trip(f"PING_PONG_OSCILLATION:{tail[0][0]}<->{tail[1][0]}")

        # 3. Semantic progress stagnation breaker (unchanged state hash across consecutive turns)
        if len(self.events) >= self.stagnation_threshold:
            recent_prog = [e.progress_hash for e in self.events[-self.stagnation_threshold :]]
            if len(set(recent_prog)) == 1:
                return self._trip(f"PROGRESS_STAGNATION:{self.stagnation_threshold}_TURNS")

        return {
            "allowed": True,
            "circuit_open": False,
            "reason": "OK",
            "fallback_action": None,
            "turn": next_turn,
            "remaining_turns": self.max_turns - next_turn,
            "elapsed_seconds": round(elapsed, 3),
        }

    def _trip(self, reason: str) -> dict[str, Any]:
        self.circuit_open = True
        self.trip_reason = reason
        return {
            "allowed": False,
            "circuit_open": True,
            "reason": reason,
            "fallback_action": "safe_halt_or_escalate",
            "turn": len(self.events),
        }

    def reset_with_operator_override(self, operator_token: str) -> bool:
        if not operator_token or len(operator_token.strip()) < 8:
            return False
        self.circuit_open = False
        self.trip_reason = None
        self.events.clear()
        self.call_counts.clear()
        self.start_ts = None
        return True


TYPE_MAP: dict[str, type | tuple[type, ...]] = {
    "str": str,
    "int": int,
    "float": (int, float),
    "bool": bool,
    "list": list,
    "dict": dict,
}


class HandoffContractValidator:
    """Enforce typed inter-agent handoff contracts, role transitions, and delegation depth caps."""

    def __init__(
        self,
        allowed_transitions: dict[str, set[str]],
        schemas: dict[str, dict[str, str]],
        max_delegation_depth: int = 3,
    ) -> None:
        self.allowed_transitions = allowed_transitions
        self.schemas = schemas
        self.max_delegation_depth = max_delegation_depth

    def validate_handoff(
        self,
        from_role: str,
        to_role: str,
        schema_name: str,
        payload: dict[str, Any],
        delegation_depth: int,
        granted_scopes: set[str],
        requested_scopes: set[str],
    ) -> dict[str, Any]:
        errors: list[str] = []
        if delegation_depth > self.max_delegation_depth:
            errors.append(f"DELEGATION_DEPTH_EXCEEDED:{delegation_depth}>{self.max_delegation_depth}")
        if delegation_depth < 0:
            errors.append("INVALID_DELEGATION_DEPTH")

        allowed_targets = self.allowed_transitions.get(from_role, set())
        if to_role not in allowed_targets:
            errors.append(f"UNAUTHORIZED_TRANSITION:{from_role}->{to_role}")

        # Prevent privilege escalation on handoff
        escalated = sorted(requested_scopes - granted_scopes)
        if escalated:
            errors.append(f"SCOPE_ESCALATION:{','.join(escalated)}")

        schema = self.schemas.get(schema_name)
        if schema is None:
            errors.append(f"UNKNOWN_SCHEMA:{schema_name}")
        else:
            if not isinstance(payload, dict):
                errors.append("PAYLOAD_NOT_OBJECT")
            else:
                # Reject unknown extra keys (additionalProperties: false)
                extra = sorted(set(payload.keys()) - set(schema.keys()))
                if extra:
                    errors.append(f"UNEXPECTED_KEYS:{','.join(extra)}")
                for field_name, type_name in schema.items():
                    if field_name not in payload:
                        errors.append(f"MISSING_FIELD:{field_name}")
                        continue
                    val = payload[field_name]
                    expected_t = TYPE_MAP[type_name]
                    if type_name == "int" and isinstance(val, bool):
                        errors.append(f"TYPE_MISMATCH:{field_name}:expected_int")
                    elif type_name == "float" and isinstance(val, bool):
                        errors.append(f"TYPE_MISMATCH:{field_name}:expected_float")
                    elif not isinstance(val, expected_t):
                        errors.append(f"TYPE_MISMATCH:{field_name}:expected_{type_name}")

        return {
            "accepted": len(errors) == 0,
            "from_role": from_role,
            "to_role": to_role,
            "schema_name": schema_name,
            "delegation_depth": delegation_depth,
            "errors": errors,
        }


@dataclass
class AgentVote:
    agent_id: str
    verdict: str  # "APPROVE" | "REJECT" | "ABSTAIN"
    confidence: float
    weight: float = 1.0
    rationale: str = ""


class ConsensusQuorumEvaluator:
    """Weighted multi-agent verifier/critic quorum voting with fail-closed split-vote abstention."""

    def __init__(self, min_quorum_ratio: float = 0.67, min_voters: int = 3, min_confidence: float = 0.60) -> None:
        if not (0.5 < min_quorum_ratio <= 1.0):
            raise ValueError("min_quorum_ratio must be in (0.5, 1.0]")
        self.min_quorum_ratio = min_quorum_ratio
        self.min_voters = min_voters
        self.min_confidence = min_confidence

    def evaluate(self, votes: list[AgentVote]) -> dict[str, Any]:
        # Deduplicate by agent_id to prevent Sybil ballot stuffing
        dedup: dict[str, AgentVote] = {}
        duplicate_voters: list[str] = []
        for v in votes:
            if v.agent_id in dedup:
                duplicate_voters.append(v.agent_id)
                continue
            dedup[v.agent_id] = v

        if duplicate_voters:
            return {
                "decision": "ESCALATE",
                "reason": f"DUPLICATE_VOTER_DETECTED:{','.join(sorted(set(duplicate_voters)))}",
                "approve_ratio": 0.0,
                "reject_ratio": 0.0,
                "active_voters": len(dedup),
            }

        eligible = [
            v for v in dedup.values()
            if v.verdict in ("APPROVE", "REJECT") and v.confidence >= self.min_confidence and v.weight > 0
        ]
        if len(eligible) < self.min_voters:
            return {
                "decision": "ABSTAIN_ESCALATE",
                "reason": f"INSUFFICIENT_QUORUM:{len(eligible)}<{self.min_voters}",
                "approve_ratio": 0.0,
                "reject_ratio": 0.0,
                "active_voters": len(eligible),
            }

        total_w = sum(v.weight for v in eligible)
        app_w = sum(v.weight for v in eligible if v.verdict == "APPROVE")
        rej_w = sum(v.weight for v in eligible if v.verdict == "REJECT")
        app_ratio = round(app_w / total_w, 4)
        rej_ratio = round(rej_w / total_w, 4)

        if app_ratio >= self.min_quorum_ratio:
            decision = "APPROVE"
            reason = "QUORUM_APPROVED"
        elif rej_ratio >= self.min_quorum_ratio:
            decision = "REJECT"
            reason = "QUORUM_REJECTED"
        else:
            decision = "ABSTAIN_ESCALATE"
            reason = "SPLIT_VOTE_NO_QUORUM"

        return {
            "decision": decision,
            "reason": reason,
            "approve_ratio": app_ratio,
            "reject_ratio": rej_ratio,
            "active_voters": len(eligible),
        }
