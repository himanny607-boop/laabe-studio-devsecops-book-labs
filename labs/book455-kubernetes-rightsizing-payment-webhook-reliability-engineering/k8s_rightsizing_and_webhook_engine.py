#!/usr/bin/env python3
"""Kubernetes workload rightsizing engine, payment webhook HMAC/idempotency filter & micro-cent ledger."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any


class KubernetesWorkloadRightsizingEngine:
    """Computes VPA/Karpenter CPU+Memory slack, recommended requests, and monthly FinOps savings."""

    CPU_CORE_MONTHLY_USD = 24.50
    MEM_GB_MONTHLY_USD = 3.20

    def evaluate_workloads(self, workloads: list[dict[str, Any]]) -> dict[str, Any]:
        if not workloads:
            raise ValueError("Non-empty workloads list required")

        baseline_usd = 0.0
        rightsized_usd = 0.0
        violations: list[str] = []

        for w in workloads:
            name = str(w.get("deployment", "")).strip()
            replicas = int(w.get("replicas", 0))
            req_cpu = float(w.get("requested_cpu_cores", -1.0))
            p95_cpu = float(w.get("p95_cpu_cores", -1.0))
            req_mem = float(w.get("requested_mem_gb", -1.0))
            p95_mem = float(w.get("p95_mem_gb", -1.0))
            limit_ratio = float(w.get("limit_to_request_ratio", 99.0))
            has_pdb = bool(w.get("has_pdb", False))
            spot_ready = bool(w.get("karpenter_spot_enabled", False))
            if not name or replicas <= 0 or req_cpu <= 0 or p95_cpu <= 0 or req_mem <= 0 or p95_mem <= 0:
                raise ValueError("Invalid Kubernetes workload capacity metrics")

            base_cost = replicas * (req_cpu * self.CPU_CORE_MONTHLY_USD + req_mem * self.MEM_GB_MONTHLY_USD)
            target_cpu = round(max(p95_cpu * 1.15, 0.05), 4)
            target_mem = round(max(p95_mem * 1.15, 0.125), 4)
            spot_factor = 0.42 if spot_ready else 1.0
            opt_cost = replicas * spot_factor * (target_cpu * self.CPU_CORE_MONTHLY_USD + target_mem * self.MEM_GB_MONTHLY_USD)

            baseline_usd += base_cost
            rightsized_usd += opt_cost

            if req_cpu > p95_cpu * 2.0 or req_mem > p95_mem * 2.0:
                violations.append(f"{name}:OVERPROVISIONED_GT_2X")
            if limit_ratio > 2.0:
                violations.append(f"{name}:LIMIT_RATIO_GT_2X")
            if not has_pdb:
                violations.append(f"{name}:MISSING_PDB")

        savings_usd = round(max(0.0, baseline_usd - rightsized_usd), 2)
        savings_pct = round((savings_usd / baseline_usd) * 100.0, 2) if baseline_usd > 0 else 0.0
        return {
            "workloads_evaluated": len(workloads),
            "baseline_monthly_usd": round(baseline_usd, 2),
            "rightsized_monthly_usd": round(rightsized_usd, 2),
            "monthly_savings_usd": savings_usd,
            "savings_pct": savings_pct,
            "violation_count": len(violations),
            "violations": violations,
            "rightsizing_compliant": len(violations) == 0,
        }


class PaymentWebhookIdempotencyEngine:
    """Verifies HMAC-SHA256 webhook signatures, <=300s replay windows & atomic event_id idempotency."""

    @staticmethod
    def sign_payload(secret: str, timestamp: int, raw_body: str) -> str:
        msg = f"{timestamp}.{raw_body}".encode("utf-8")
        return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def process_webhooks(
        self,
        events: list[dict[str, Any]],
        webhook_secret: str,
        now_ts: int,
        max_replay_sec: int = 300,
    ) -> dict[str, Any]:
        if not events or len(webhook_secret) < 16 or max_replay_sec <= 0:
            raise ValueError("Events, >=16-char webhook_secret, and positive max_replay_sec required")

        seen_ids: set[str] = set()
        accepted = 0
        deduplicated = 0
        rejected = 0
        settled_micro_cents = 0
        violations: list[str] = []

        for ev in events:
            eid = str(ev.get("event_id", "")).strip()
            ts = int(ev.get("timestamp", 0))
            raw_body = str(ev.get("raw_body", ""))
            sig = str(ev.get("signature", "")).strip()
            amount_mc = int(ev.get("amount_micro_cents", 0))

            if not eid or not raw_body or amount_mc < 0:
                rejected += 1
                violations.append(f"{eid or 'unknown'}:MALFORMED_EVENT")
                continue

            if abs(now_ts - ts) > max_replay_sec:
                rejected += 1
                violations.append(f"{eid}:STALE_TIMESTAMP")
                continue

            expected_sig = self.sign_payload(webhook_secret, ts, raw_body)
            if not hmac.compare_digest(expected_sig, sig):
                rejected += 1
                violations.append(f"{eid}:INVALID_HMAC_SIGNATURE")
                continue

            if eid in seen_ids:
                deduplicated += 1
                continue

            seen_ids.add(eid)
            accepted += 1
            settled_micro_cents += amount_mc

        return {
            "events_received": len(events),
            "accepted_unique_count": accepted,
            "deduplicated_replay_count": deduplicated,
            "rejected_count": rejected,
            "settled_micro_cents": settled_micro_cents,
            "violation_count": len(violations),
            "violations": violations,
            "webhook_integrity_clean": rejected == 0,
        }


class FinopsAndPaymentMicroCentLedger:
    """Allocates Kubernetes compute + payment settlement fees in exact integer micro-cents."""

    def reconcile_namespace_and_settlement_spend(
        self,
        total_invoice_usd: float,
        namespace_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_invoice_usd <= 0 or not namespace_shares:
            raise ValueError("Positive total_invoice_usd and non-empty namespace_shares required")

        total_micro_cents = int(round(total_invoice_usd * 1_000_000))
        total_units = sum(float(n.get("weighted_cpu_mem_tx_units", 0.0)) for n in namespace_shares)
        if total_units <= 0:
            raise ValueError("Total weighted_cpu_mem_tx_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, ns in enumerate(namespace_shares):
            name = str(ns.get("namespace", "")).strip()
            units = float(ns.get("weighted_cpu_mem_tx_units", -1.0))
            if not name or units < 0:
                raise ValueError("Each namespace share requires non-empty namespace and units >= 0")
            if idx < len(namespace_shares) - 1:
                share = int((units / total_units) * total_micro_cents)
                allocations[name] = allocations.get(name, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[name] = allocations.get(name, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "namespace_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
