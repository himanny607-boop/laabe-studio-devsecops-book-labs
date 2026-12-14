#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 347 Companion Lab (Lab #126) -- EU AI Act Risk Classifier, Cross-Framework Mapper & Model Card Validator
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set, Tuple

from ai_compliance_policy_auditor import HIGH_RISK_DOMAINS, PROHIBITED_PRACTICES

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
GPAI_SYSTEMIC_FLOPS_THRESHOLD = 1e25


@dataclass(frozen=True)
class RiskClassificationResult:
    system_id: str
    risk_tier: str  # prohibited | high_risk | limited_risk | minimal_risk
    gpai_systemic_risk: bool
    triggered_articles: Tuple[str, ...]
    mandatory_obligations: Tuple[str, ...]


class EUAIActRiskClassifier:
    """Deterministic EU AI Act (Regulation (EU) 2024/1689) risk-tiering engine."""

    def classify(self, spec: Dict[str, Any]) -> RiskClassificationResult:
        system_id = str(spec.get("system_id", "unnamed"))
        practices = [p for p in spec.get("practices", []) if p in PROHIBITED_PRACTICES]
        domain = str(spec.get("domain", "general_productivity"))
        safety_component = bool(spec.get("eu_harmonized_safety_component", False))
        interacts_with_humans = bool(spec.get("interacts_with_humans", False))
        generates_synthetic = bool(spec.get("generates_synthetic_content", False))
        is_gpai = bool(spec.get("is_gpai", False))
        flops = float(spec.get("training_compute_flops", 0.0))
        gpai_systemic = bool(is_gpai and flops >= GPAI_SYSTEMIC_FLOPS_THRESHOLD)

        articles: List[str] = []
        obligations: List[str] = []

        if practices:
            articles.append("Art. 5 (Prohibited AI Practices)")
            obligations.append("IMMEDIATE_DEPLOYMENT_BAN")
            return RiskClassificationResult(
                system_id=system_id,
                risk_tier="prohibited",
                gpai_systemic_risk=gpai_systemic,
                triggered_articles=tuple(articles),
                mandatory_obligations=tuple(obligations),
            )

        if domain in HIGH_RISK_DOMAINS or safety_component:
            tier = "high_risk"
            articles.extend([
                "Art. 6 / Annex III (High-Risk AI)",
                "Art. 9 (Risk Management)",
                "Art. 10 (Data Governance)",
                "Art. 11 / Annex IV (Technical Docs)",
                "Art. 12 (Logging)",
                "Art. 13 (Transparency)",
                "Art. 14 (Human Oversight)",
                "Art. 15 (Accuracy & Cybersecurity)",
                "Art. 27 (FRIA)",
                "Art. 43 (Conformity Assessment)",
            ])
            obligations.extend([
                "CONTINUOUS_RISK_MANAGEMENT",
                "DATA_LINEAGE_AND_BIAS_AUDIT",
                "ANNEX_IV_MODEL_CARD",
                "AUTO_EVENT_LOGGING_180D",
                "HUMAN_OVERSIGHT_KILL_SWITCH",
                "CONFORMITY_ASSESSMENT_CE",
                "EU_DB_REGISTRATION",
            ])
        elif interacts_with_humans or generates_synthetic:
            tier = "limited_risk"
            articles.append("Art. 50 (Transparency Obligations)")
            obligations.append("AI_INTERACTION_DISCLOSURE")
            if generates_synthetic:
                obligations.append("C2PA_SYNTHETIC_WATERMARK")
        else:
            tier = "minimal_risk"
            articles.append("Art. 4 (AI Literacy) & Art. 95 (Voluntary Codes)")
            obligations.append("STAFF_AI_LITERACY")

        if is_gpai:
            articles.append("Art. 53 (GPAI Provider Obligations)")
            obligations.extend(["GPAI_TRAINING_SUMMARY", "COPYRIGHT_OPT_OUT_POLICY"])
            if gpai_systemic:
                articles.append("Art. 55 (GPAI Systemic Risk)")
                obligations.extend(["SYSTEMIC_REDTEAM_EVAL", "EU_AI_OFFICE_INCIDENT_NOTIFY"])

        return RiskClassificationResult(
            system_id=system_id,
            risk_tier=tier,
            gpai_systemic_risk=gpai_systemic,
            triggered_articles=tuple(articles),
            mandatory_obligations=tuple(obligations),
        )


@dataclass(frozen=True)
class ControlCrosswalkEntry:
    control_key: str
    eu_ai_act: str
    nist_ai_rmf: str
    iso_42001: str
    artifact_required: str


DEFAULT_CROSSWALK: Tuple[ControlCrosswalkEntry, ...] = (
    ControlCrosswalkEntry("risk_governance", "Art. 9", "GOVERN 1.3 / MANAGE 1.1", "Cl. 6.1.2 / A.5.2", "Living Risk Register & FRIA"),
    ControlCrosswalkEntry("data_quality_bias", "Art. 10", "MEASURE 2.11 / MAP 2.3", "A.7.2 / A.7.4", "Dataset Lineage & Disparity Report"),
    ControlCrosswalkEntry("technical_dossier", "Art. 11 / Annex IV", "MAP 1.6 / GOVERN 1.4", "A.6.2.4", "Annex IV Model Card + SHA-256"),
    ControlCrosswalkEntry("automatic_logging", "Art. 12 / Art. 19", "MEASURE 2.8", "A.6.2.8", "Tamper-Evident Audit Log (>=180d)"),
    ControlCrosswalkEntry("transparency_notice", "Art. 13 / Art. 50", "MAP 3.4 / GOVERN 4.2", "A.8.2 / A.8.3", "Deployer Instructions & C2PA Mark"),
    ControlCrosswalkEntry("human_oversight", "Art. 14", "GOVERN 3.2 / MANAGE 2.4", "A.9.3", "HITL Override & Kill-Switch Runbook"),
    ControlCrosswalkEntry("robustness_security", "Art. 15", "MEASURE 2.5 / MEASURE 2.7", "A.6.2.5", "Red-Team & Adversarial Eval Report"),
    ControlCrosswalkEntry("quality_management", "Art. 17", "GOVERN 1.2 / GOVERN 1.7", "Cl. 4-10 / SoA", "Signed ISO 42001 SoA & QMS"),
    ControlCrosswalkEntry("third_party_chain", "Art. 25 / Art. 28", "GOVERN 6.1 / GOVERN 6.2", "A.10.2 / A.10.3", "Vendor Attestation & AI-BOM"),
    ControlCrosswalkEntry("post_market_capa", "Art. 72 / Art. 73", "MANAGE 4.1 / MANAGE 4.2", "Cl. 9.1 / Cl. 10.2", "Drift Telemetry & Incident SLA Log"),
)


class CrossFrameworkControlMapper:
    """Maps implemented engineering controls across EU AI Act, NIST AI RMF 1.0, and ISO/IEC 42001."""

    def __init__(self, crosswalk: Tuple[ControlCrosswalkEntry, ...] = DEFAULT_CROSSWALK) -> None:
        self._entries = {e.control_key: e for e in crosswalk}

    def all_control_keys(self) -> Set[str]:
        return set(self._entries.keys())

    def lookup(self, control_key: str) -> ControlCrosswalkEntry:
        if control_key not in self._entries:
            raise KeyError(f"Unknown control_key: {control_key}")
        return self._entries[control_key]

    def evaluate_coverage(self, implemented_keys: Set[str]) -> Dict[str, Any]:
        valid_impl = implemented_keys.intersection(self._entries.keys())
        missing = sorted(set(self._entries.keys()) - valid_impl)
        total = len(self._entries)
        pct = round((len(valid_impl) / total) * 100.0, 2) if total else 0.0
        return {
            "total_controls": total,
            "implemented_count": len(valid_impl),
            "coverage_pct": pct,
            "missing_controls": missing,
            "missing_eu_articles": [self._entries[k].eu_ai_act for k in missing],
            "missing_nist_refs": [self._entries[k].nist_ai_rmf for k in missing],
            "missing_iso42001_refs": [self._entries[k].iso_42001 for k in missing],
            "audit_ready": len(missing) == 0,
        }


REQUIRED_MODEL_CARD_FIELDS = (
    "model_id",
    "version",
    "provider",
    "intended_purpose",
    "prohibited_uses",
    "training_data_summary",
    "evaluation_metrics",
    "known_limitations",
    "human_oversight_protocol",
    "artifact_sha256",
    "last_validated_utc",
)


class ModelCardValidator:
    """Validates Annex IV / ISO 42001 A.6.2.4 structured AI model cards."""

    def validate(self, card: Dict[str, Any]) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        for field_name in REQUIRED_MODEL_CARD_FIELDS:
            val = card.get(field_name)
            if val is None or (isinstance(val, str) and not val.strip()) or (isinstance(val, (list, dict)) and len(val) == 0):
                errors.append(f"missing_or_empty:{field_name}")
        digest = str(card.get("artifact_sha256", ""))
        if digest and not HEX64_RE.match(digest):
            errors.append("invalid_sha256:artifact_sha256")
        metrics = card.get("evaluation_metrics")
        if isinstance(metrics, dict):
            for metric_name in ("accuracy", "max_subgroup_disparity"):
                if metric_name not in metrics:
                    errors.append(f"missing_metric:{metric_name}")
            if "accuracy" in metrics and not (0.0 <= float(metrics["accuracy"]) <= 1.0):
                errors.append("out_of_range:accuracy")
            if "max_subgroup_disparity" in metrics and float(metrics["max_subgroup_disparity"]) > 0.05:
                errors.append("disparity_exceeds_limit:max_subgroup_disparity")
        return (len(errors) == 0, errors)
