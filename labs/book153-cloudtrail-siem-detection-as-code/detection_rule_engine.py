"""Sigma-compatible declarative CloudTrail detection rule engine (zero dependencies).

Supports dotted field traversal, rich match operators (contains, startswith,
endswith, regex, in, not_in, cidr, exists, numeric comparisons), boolean
condition expressions, sliding-window threshold aggregation, suppression rules
with audit metadata, dynamic risk scoring, and 24 built-in AWS CloudTrail
detection rules.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
import fnmatch
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Any, Optional

from cloudtrail_normalizer import NormalizedEvent, parse_utc_timestamp

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_BASE_SCORE = {
    "critical": 90,
    "high": 75,
    "medium": 50,
    "low": 25,
    "info": 10,
}
SUPPORTED_OPERATORS = {
    "eq",
    "ne",
    "contains",
    "startswith",
    "endswith",
    "regex",
    "in",
    "not_in",
    "cidr",
    "exists",
    "gt",
    "gte",
    "lt",
    "lte",
}

_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_]*", re.IGNORECASE)


def extract_field(event: NormalizedEvent | dict[str, Any], field_path: str) -> tuple[bool, Any]:
    """Traverse a dotted path on a NormalizedEvent or nested dictionary."""
    if isinstance(event, NormalizedEvent):
        parts = field_path.split(".")
        first = parts[0]
        if hasattr(event, first):
            current: Any = getattr(event, first)
            remaining = parts[1:]
        elif first in event.raw_event:
            current = event.raw_event[first]
            remaining = parts[1:]
        else:
            return False, None
    elif isinstance(event, dict):
        parts = field_path.split(".")
        current = event
        remaining = parts
    else:
        return False, None

    for part in remaining:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list):
            extracted: list[Any] = []
            for item in current:
                if isinstance(item, dict) and part in item:
                    extracted.append(item[part])
            if not extracted:
                return False, None
            current = extracted
        else:
            return False, None
    return True, current


def _flatten_to_strings(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, (str, int, float, bool)):
        return [str(val)]
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            out.extend(_flatten_to_strings(item))
        return out
    return [json.dumps(val, sort_keys=True)]


def _match_operator(exists: bool, actual: Any, operator: str, expected: Any) -> bool:
    if operator == "exists":
        want_exists = bool(expected)
        present = exists and actual is not None and actual != "" and actual != [] and actual != {}
        return present is want_exists

    if not exists:
        return operator == "not_in" or operator == "ne"

    if operator == "eq":
        if isinstance(expected, bool):
            return actual is expected
        if isinstance(actual, list):
            return expected in actual
        return actual == expected

    if operator == "ne":
        if isinstance(expected, bool):
            return actual is not expected
        if isinstance(actual, list):
            return expected not in actual
        return actual != expected

    if operator == "in":
        targets = expected if isinstance(expected, (list, tuple, set)) else [expected]
        if isinstance(actual, list):
            return any(a in targets for a in actual)
        return actual in targets

    if operator == "not_in":
        targets = expected if isinstance(expected, (list, tuple, set)) else [expected]
        if isinstance(actual, list):
            return all(a not in targets for a in actual)
        return actual not in targets

    if operator == "contains":
        haystacks = _flatten_to_strings(actual)
        needles = expected if isinstance(expected, list) else [expected]
        return any(str(n).lower() in h.lower() for h in haystacks for n in needles)

    if operator == "startswith":
        haystacks = _flatten_to_strings(actual)
        prefixes = expected if isinstance(expected, list) else [expected]
        return any(h.lower().startswith(str(p).lower()) for h in haystacks for p in prefixes)

    if operator == "endswith":
        haystacks = _flatten_to_strings(actual)
        suffixes = expected if isinstance(expected, list) else [expected]
        return any(h.lower().endswith(str(s).lower()) for h in haystacks for s in suffixes)

    if operator == "regex":
        haystacks = _flatten_to_strings(actual)
        patterns = expected if isinstance(expected, list) else [expected]
        return any(re.search(str(pat), h, flags=re.IGNORECASE) is not None for h in haystacks for pat in patterns)

    if operator == "cidr":
        cidrs = expected if isinstance(expected, list) else [expected]
        candidates = _flatten_to_strings(actual)
        for cand in candidates:
            try:
                ip_obj = ipaddress.ip_address(cand.strip())
            except ValueError:
                continue
            for net_str in cidrs:
                try:
                    if ip_obj in ipaddress.ip_network(str(net_str), strict=False):
                        return True
                except ValueError:
                    continue
        return False

    if operator in {"gt", "gte", "lt", "lte"}:
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if operator == "gt":
            return a_num > e_num
        if operator == "gte":
            return a_num >= e_num
        if operator == "lt":
            return a_num < e_num
        return a_num <= e_num

    raise ValueError(f"Unsupported operator: {operator}")


def _evaluate_selection(event: NormalizedEvent, selection: dict[str, Any]) -> bool:
    for raw_key, expected in selection.items():
        if "|" in raw_key:
            field_path, operator = raw_key.split("|", 1)
        else:
            field_path, operator = raw_key, "eq"
        exists, actual = extract_field(event, field_path.strip())
        if not _match_operator(exists, actual, operator.strip().lower(), expected):
            return False
    return True


def evaluate_boolean_condition(condition: str, selection_results: dict[str, bool]) -> bool:
    """Safely evaluate a Sigma-style boolean condition expression without eval()."""
    tokens = _TOKEN_RE.findall(condition)
    if not tokens:
        raise ValueError(f"Empty or invalid boolean condition: {condition!r}")
    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (tok := peek()) is not None and tok.lower() == "or":
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (tok := peek()) is not None and tok.lower() == "and":
            consume()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if (tok := peek()) is not None and tok.lower() == "not":
            consume()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError(f"Unexpected end of condition: {condition!r}")
        if tok == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise ValueError(f"Missing closing parenthesis in condition: {condition!r}")
            consume()
            return val
        consume()
        if tok not in selection_results:
            raise ValueError(f"Unknown selection identifier {tok!r} in condition: {condition!r}")
        return selection_results[tok]

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"Trailing tokens in condition {condition!r}: {tokens[pos:]}")
    return result


@dataclass(slots=True)
class ThresholdConfig:
    """Sliding time-window threshold configuration for burst detections."""

    group_by: list[str]
    count: int
    window_seconds: int


@dataclass(slots=True)
class DetectionRule:
    """Declarative Sigma-style detection rule definition."""

    rule_id: str
    title: str
    description: str
    severity: str
    confidence: float
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    selections: dict[str, dict[str, Any]]
    condition: str
    threshold: Optional[ThresholdConfig] = None
    tags: list[str] = field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DetectionRule:
        errors = validate_rule_dict(data)
        if errors:
            raise ValueError(f"Invalid rule {data.get('rule_id', '<unknown>')}: {'; '.join(errors)}")
        thresh_raw = data.get("threshold")
        threshold = None
        if isinstance(thresh_raw, dict):
            threshold = ThresholdConfig(
                group_by=list(thresh_raw["group_by"]),
                count=int(thresh_raw["count"]),
                window_seconds=int(thresh_raw["window_seconds"]),
            )
        return cls(
            rule_id=str(data["rule_id"]),
            title=str(data["title"]),
            description=str(data["description"]),
            severity=str(data["severity"]).lower(),
            confidence=float(data.get("confidence", 0.8)),
            mitre_tactics=list(data.get("mitre_tactics", [])),
            mitre_techniques=list(data.get("mitre_techniques", [])),
            selections=dict(data["selections"]),
            condition=str(data["condition"]),
            threshold=threshold,
            tags=list(data.get("tags", [])),
            enabled=bool(data.get("enabled", True)),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SuppressionRule:
    """Audit-tracked suppression policy to silence validated benign alerts."""

    suppression_id: str
    reason: str
    owner: str = "secops"
    rule_ids: list[str] = field(default_factory=lambda: ["*"])
    account_ids: list[str] = field(default_factory=list)
    principal_arns: list[str] = field(default_factory=list)
    source_ips: list[str] = field(default_factory=list)
    start_time: Optional[str] = None
    end_time: Optional[str] = None

    def matches(self, rule: DetectionRule, event: NormalizedEvent) -> bool:
        if self.rule_ids and "*" not in self.rule_ids and rule.rule_id not in self.rule_ids:
            return False
        if self.account_ids and event.recipient_account_id not in self.account_ids:
            return False
        if self.principal_arns:
            if not any(
                fnmatch.fnmatch(event.principal_arn, pattern) or event.principal_arn == pattern
                for pattern in self.principal_arns
            ):
                return False
        if self.source_ips:
            ip_matched = False
            for spec in self.source_ips:
                if event.source_ip == spec:
                    ip_matched = True
                    break
                try:
                    if ipaddress.ip_address(event.source_ip) in ipaddress.ip_network(spec, strict=False):
                        ip_matched = True
                        break
                except ValueError:
                    continue
            if not ip_matched:
                return False
        if self.start_time:
            _, start_ts = parse_utc_timestamp(self.start_time)
            if event.event_timestamp < start_ts:
                return False
        if self.end_time:
            _, end_ts = parse_utc_timestamp(self.end_time)
            if event.event_timestamp > end_ts:
                return False
        return True


@dataclass(slots=True)
class DetectionFinding:
    """Structured alert produced when a detection rule matches normalized events."""

    finding_id: str
    rule_id: str
    title: str
    severity: str
    base_score: int
    weighted_score: float
    confidence: float
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_time: str
    account_id: str
    aws_region: str
    principal_arn: str
    principal_type: str
    source_ip: str
    event_name: str
    event_source: str
    matched_event_ids: list[str]
    event_count: int
    suppressed: bool = False
    suppression_id: str = ""
    suppression_reason: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_rule_dict(rule: dict[str, Any]) -> list[str]:
    """Validate declarative detection rule schema and return a list of errors."""
    errors: list[str] = []
    if not isinstance(rule, dict):
        return ["Rule must be a dictionary."]
    for required in ("rule_id", "title", "description", "severity", "selections", "condition"):
        if required not in rule or not rule[required]:
            errors.append(f"Missing required field '{required}'.")
    severity = str(rule.get("severity", "")).lower()
    if severity and severity not in VALID_SEVERITIES:
        errors.append(f"Invalid severity '{severity}'; expected one of {VALID_SEVERITIES}.")
    conf = rule.get("confidence", 0.8)
    if not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        errors.append("Field 'confidence' must be a float between 0.0 and 1.0.")

    selections = rule.get("selections")
    if isinstance(selections, dict):
        for sel_name, sel_body in selections.items():
            if not isinstance(sel_body, dict) or not sel_body:
                errors.append(f"Selection '{sel_name}' must be a non-empty dictionary.")
                continue
            for key in sel_body:
                if "|" in key:
                    _, op = key.split("|", 1)
                    if op.strip().lower() not in SUPPORTED_OPERATORS:
                        errors.append(f"Unsupported operator '{op}' in selection '{sel_name}'.")
        condition = rule.get("condition")
        if isinstance(condition, str) and condition.strip():
            dummy = {name: True for name in selections}
            try:
                evaluate_boolean_condition(condition, dummy)
            except ValueError as exc:
                errors.append(str(exc))
    else:
        errors.append("Field 'selections' must be a dictionary.")

    thresh = rule.get("threshold")
    if thresh is not None:
        if not isinstance(thresh, dict):
            errors.append("Field 'threshold' must be a dictionary.")
        else:
            if not isinstance(thresh.get("group_by"), list) or not thresh["group_by"]:
                errors.append("threshold.group_by must be a non-empty list.")
            if not isinstance(thresh.get("count"), int) or thresh["count"] < 2:
                errors.append("threshold.count must be an integer >= 2.")
            if not isinstance(thresh.get("window_seconds"), int) or thresh["window_seconds"] < 1:
                errors.append("threshold.window_seconds must be a positive integer.")

    return errors


def validate_ruleset(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate a collection of rule dictionaries including duplicate ID checks."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for idx, rule in enumerate(rules):
        rule_errors = validate_rule_dict(rule)
        rid = str(rule.get("rule_id", f"index:{idx}"))
        if rid in seen_ids:
            errors.append(f"Duplicate rule_id '{rid}'.")
        seen_ids.add(rid)
        for err in rule_errors:
            errors.append(f"[{rid}] {err}")
    return {"valid": len(errors) == 0, "rule_count": len(rules), "errors": errors}


def load_rules_from_json(path: str | Path) -> list[DetectionRule]:
    """Load custom Sigma-style rules from a JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw["rules"] if isinstance(raw, dict) and isinstance(raw.get("rules"), list) else raw
    if not isinstance(items, list):
        raise ValueError("Rules JSON must contain a list of rules or {'rules': [...]}.")
    return [DetectionRule.from_dict(item) for item in items]


BUILTIN_RULE_SPECS: list[dict[str, Any]] = [
    {
        "rule_id": "CT-IAM-001",
        "title": "AWS Root Account Usage Detected",
        "description": "Detects API calls or console logins performed by the AWS account root principal.",
        "severity": "critical",
        "confidence": 0.95,
        "mitre_tactics": ["Initial Access", "Privilege Escalation"],
        "mitre_techniques": ["Valid Accounts"],
        "selections": {
            "sel_root": {"principal_type": "Root"},
            "sel_not_service": {"event_type|ne": "AwsServiceEvent"},
        },
        "condition": "sel_root and sel_not_service",
        "tags": ["aws.iam", "root"],
    },
    {
        "rule_id": "CT-IAM-002",
        "title": "AWS Console Login Without MFA",
        "description": "Detects successful AWS Management Console authentication without multi-factor authentication.",
        "severity": "high",
        "confidence": 0.90,
        "mitre_tactics": ["Initial Access", "Defense Evasion"],
        "mitre_techniques": ["Valid Accounts"],
        "selections": {
            "sel_login": {
                "event_name": "ConsoleLogin",
                "response_elements.ConsoleLogin": "Success",
            },
            "sel_no_mfa": {"mfa_authenticated": False},
        },
        "condition": "sel_login and sel_no_mfa",
        "tags": ["aws.signin", "mfa"],
    },
    {
        "rule_id": "CT-LOG-001",
        "title": "CloudTrail Logging Stopped or Trail Deleted",
        "description": "Detects attempts to blind audit telemetry via StopLogging or DeleteTrail.",
        "severity": "critical",
        "confidence": 0.98,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_evasion": {
                "event_source": "cloudtrail.amazonaws.com",
                "event_name|in": ["StopLogging", "DeleteTrail", "DeleteEventDataStore"],
            }
        },
        "condition": "sel_evasion",
        "tags": ["aws.cloudtrail", "defense-evasion"],
    },
    {
        "rule_id": "CT-LOG-002",
        "title": "CloudTrail Configuration or Event Selector Modified",
        "description": "Detects modifications to trail selectors, multi-region settings, or log file validation.",
        "severity": "high",
        "confidence": 0.85,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_mod": {
                "event_source": "cloudtrail.amazonaws.com",
                "event_name|in": ["UpdateTrail", "PutEventSelectors", "PutInsightSelectors"],
            }
        },
        "condition": "sel_mod",
        "tags": ["aws.cloudtrail", "config-tamper"],
    },
    {
        "rule_id": "CT-SEC-001",
        "title": "AWS GuardDuty Detector Disabled or Deleted",
        "description": "Detects disruption of AWS GuardDuty threat detection or suppression filters.",
        "severity": "critical",
        "confidence": 0.95,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_gd": {
                "event_source": "guardduty.amazonaws.com",
                "event_name|in": [
                    "DeleteDetector",
                    "StopMonitoringMembers",
                    "DisassociateFromMasterAccount",
                    "DeletePublishingDestination",
                ],
            },
            "sel_disable": {
                "event_source": "guardduty.amazonaws.com",
                "event_name": "UpdateDetector",
                "request_parameters.enable": False,
            },
        },
        "condition": "sel_gd or sel_disable",
        "tags": ["aws.guardduty"],
    },
    {
        "rule_id": "CT-SEC-002",
        "title": "AWS Security Hub Disabled or Standard Removed",
        "description": "Detects disabling of AWS Security Hub or removal of monitoring standards.",
        "severity": "high",
        "confidence": 0.92,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_sh": {
                "event_source": "securityhub.amazonaws.com",
                "event_name|in": [
                    "DisableSecurityHub",
                    "DeleteMembers",
                    "DisassociateMembers",
                    "BatchDisableStandards",
                ],
            }
        },
        "condition": "sel_sh",
        "tags": ["aws.securityhub"],
    },
    {
        "rule_id": "CT-IAM-003",
        "title": "IAM Access Key Created for Persistence",
        "description": "Detects creation of long-lived IAM programmatic access keys.",
        "severity": "high",
        "confidence": 0.82,
        "mitre_tactics": ["Persistence", "Credential Access"],
        "mitre_techniques": ["Account Manipulation"],
        "selections": {
            "sel_key": {
                "event_source": "iam.amazonaws.com",
                "event_name": "CreateAccessKey",
                "error_code": "",
            }
        },
        "condition": "sel_key",
        "tags": ["aws.iam", "persistence"],
    },
    {
        "rule_id": "CT-IAM-004",
        "title": "High-Privilege Managed Policy Attached",
        "description": "Detects attachment of AdministratorAccess or PowerUser managed policies to an identity.",
        "severity": "critical",
        "confidence": 0.93,
        "mitre_tactics": ["Privilege Escalation"],
        "mitre_techniques": ["Account Manipulation"],
        "selections": {
            "sel_attach": {
                "event_source": "iam.amazonaws.com",
                "event_name|in": ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"],
                "request_parameters.policyArn|contains": [
                    "AdministratorAccess",
                    "IAMFullAccess",
                    "PowerUserAccess",
                ],
            }
        },
        "condition": "sel_attach",
        "tags": ["aws.iam", "privilege-escalation"],
    },
    {
        "rule_id": "CT-IAM-005",
        "title": "Inline IAM Policy Created or Overwritten",
        "description": "Detects PutUserPolicy, PutRolePolicy, or PutGroupPolicy granting inline permissions.",
        "severity": "high",
        "confidence": 0.85,
        "mitre_tactics": ["Privilege Escalation", "Persistence"],
        "mitre_techniques": ["Account Manipulation"],
        "selections": {
            "sel_inline": {
                "event_source": "iam.amazonaws.com",
                "event_name|in": ["PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"],
                "error_code": "",
            }
        },
        "condition": "sel_inline",
        "tags": ["aws.iam", "inline-policy"],
    },
    {
        "rule_id": "CT-IAM-006",
        "title": "IAM Role AssumeRole Trust Policy Modified",
        "description": "Detects UpdateAssumeRolePolicy changes that may introduce external trust principals.",
        "severity": "high",
        "confidence": 0.88,
        "mitre_tactics": ["Privilege Escalation", "Persistence"],
        "mitre_techniques": ["Account Manipulation"],
        "selections": {
            "sel_trust": {
                "event_source": "iam.amazonaws.com",
                "event_name": "UpdateAssumeRolePolicy",
                "error_code": "",
            }
        },
        "condition": "sel_trust",
        "tags": ["aws.iam", "trust-policy"],
    },
    {
        "rule_id": "CT-IAM-007",
        "title": "Lambda Function Created or Updated with Execution Role",
        "description": "Detects serverless privilege escalation paths using CreateFunction or UpdateFunctionCode with role assignment.",
        "severity": "high",
        "confidence": 0.80,
        "mitre_tactics": ["Privilege Escalation"],
        "mitre_techniques": ["Valid Accounts"],
        "selections": {
            "sel_lambda": {
                "event_source": "lambda.amazonaws.com",
                "event_name|in": ["CreateFunction20150331", "CreateFunction", "UpdateFunctionConfiguration20150331v2"],
                "request_parameters.role|exists": True,
            }
        },
        "condition": "sel_lambda",
        "tags": ["aws.lambda", "passrole"],
    },
    {
        "rule_id": "CT-IAM-008",
        "title": "EC2 Instance Launched or Modified with IAM Instance Profile",
        "description": "Detects EC2 RunInstances or AssociateIamInstanceProfile attaching privileged compute roles.",
        "severity": "medium",
        "confidence": 0.78,
        "mitre_tactics": ["Privilege Escalation"],
        "mitre_techniques": ["Valid Accounts"],
        "selections": {
            "sel_run": {
                "event_source": "ec2.amazonaws.com",
                "event_name": "RunInstances",
                "request_parameters.iamInstanceProfile|exists": True,
            },
            "sel_assoc": {
                "event_source": "ec2.amazonaws.com",
                "event_name|in": ["AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation"],
            },
        },
        "condition": "sel_run or sel_assoc",
        "tags": ["aws.ec2", "passrole"],
    },
    {
        "rule_id": "CT-STS-001",
        "title": "STS AssumeRole Pivot to Target Role",
        "description": "Detects STS AssumeRole requests targeting an external or privileged role ARN.",
        "severity": "medium",
        "confidence": 0.80,
        "mitre_tactics": ["Lateral Movement"],
        "mitre_techniques": ["Use Alternate Authentication Material"],
        "selections": {
            "sel_sts": {
                "event_source": "sts.amazonaws.com",
                "event_name": "AssumeRole",
                "request_parameters.roleArn|startswith": "arn:aws:iam::",
                "error_code": "",
            },
            "sel_not_service": {"principal_type|ne": "AWSService"},
        },
        "condition": "sel_sts and sel_not_service",
        "tags": ["aws.sts", "lateral-movement"],
    },
    {
        "rule_id": "CT-KMS-001",
        "title": "KMS Customer Managed Key Disabled or Scheduled for Deletion",
        "description": "Detects disruptive cryptographic actions against AWS KMS keys.",
        "severity": "critical",
        "confidence": 0.96,
        "mitre_tactics": ["Impact", "Defense Evasion"],
        "mitre_techniques": ["Data Destruction"],
        "selections": {
            "sel_kms": {
                "event_source": "kms.amazonaws.com",
                "event_name|in": ["ScheduleKeyDeletion", "DisableKey"],
                "error_code": "",
            }
        },
        "condition": "sel_kms",
        "tags": ["aws.kms", "impact"],
    },
    {
        "rule_id": "CT-S3-001",
        "title": "S3 Bucket Policy Public Exposure",
        "description": "Detects S3 PutBucketPolicy statements granting wildcard public principal access.",
        "severity": "critical",
        "confidence": 0.92,
        "mitre_tactics": ["Exfiltration", "Impact"],
        "mitre_techniques": ["Transfer Data to Cloud Account"],
        "selections": {
            "sel_s3_pub": {
                "event_source": "s3.amazonaws.com",
                "event_name": "PutBucketPolicy",
                "request_parameters.bucketPolicy|contains": ["\"Principal\":\"*\"", "\"Principal\": \"*\"", "AWS\":\"*"],
            }
        },
        "condition": "sel_s3_pub",
        "tags": ["aws.s3", "public-exposure"],
    },
    {
        "rule_id": "CT-S3-002",
        "title": "S3 Bucket Encryption or Public Access Block Removed",
        "description": "Detects removal of default S3 encryption or account/bucket public access blocks.",
        "severity": "high",
        "confidence": 0.90,
        "mitre_tactics": ["Defense Evasion", "Exfiltration"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_s3_weak": {
                "event_source": "s3.amazonaws.com",
                "event_name|in": [
                    "DeleteBucketEncryption",
                    "DeleteBucketPublicAccessBlock",
                    "DeleteAccountPublicAccessBlock",
                ],
                "error_code": "",
            }
        },
        "condition": "sel_s3_weak",
        "tags": ["aws.s3", "hardening"],
    },
    {
        "rule_id": "CT-EC2-001",
        "title": "EC2 Security Group Ingress Open to World on SSH or RDP",
        "description": "Detects AuthorizeSecurityGroupIngress exposing port 22 or 3389 to 0.0.0.0/0.",
        "severity": "high",
        "confidence": 0.91,
        "mitre_tactics": ["Initial Access", "Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_sg": {
                "event_source": "ec2.amazonaws.com",
                "event_name": "AuthorizeSecurityGroupIngress",
                "request_parameters|contains": "0.0.0.0/0",
            },
            "sel_port": {
                "request_parameters|regex": r"(\"fromPort\":\s*(22|3389)\b|\"toPort\":\s*(22|3389)\b)"
            },
        },
        "condition": "sel_sg and sel_port",
        "tags": ["aws.ec2", "network-exposure"],
    },
    {
        "rule_id": "CT-SEC-003",
        "title": "Bulk Secrets Manager Secret Retrieval Burst",
        "description": "Detects rapid retrieval of multiple AWS Secrets Manager secrets within a short time window.",
        "severity": "high",
        "confidence": 0.89,
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["Steal Application Access Token"],
        "selections": {
            "sel_secret": {
                "event_source": "secretsmanager.amazonaws.com",
                "event_name|in": ["GetSecretValue", "BatchGetSecretValue"],
                "error_code": "",
            }
        },
        "condition": "sel_secret",
        "threshold": {
            "group_by": ["principal_arn", "recipient_account_id"],
            "count": 5,
            "window_seconds": 300,
        },
        "tags": ["aws.secretsmanager", "threshold"],
    },
    {
        "rule_id": "CT-SSM-001",
        "title": "SSM SendCommand Remote Execution on Fleet",
        "description": "Detects remote command execution across EC2 instances via AWS Systems Manager.",
        "severity": "high",
        "confidence": 0.84,
        "mitre_tactics": ["Execution", "Lateral Movement"],
        "mitre_techniques": ["Command and Scripting Interpreter"],
        "selections": {
            "sel_ssm": {
                "event_source": "ssm.amazonaws.com",
                "event_name": "SendCommand",
                "error_code": "",
            }
        },
        "condition": "sel_ssm",
        "tags": ["aws.ssm", "execution"],
    },
    {
        "rule_id": "CT-EBS-001",
        "title": "EBS Snapshot Shared with External Account or Publicly",
        "description": "Detects ModifySnapshotAttribute sharing EBS volume snapshots outside the owning account.",
        "severity": "critical",
        "confidence": 0.94,
        "mitre_tactics": ["Exfiltration"],
        "mitre_techniques": ["Transfer Data to Cloud Account"],
        "selections": {
            "sel_ebs": {
                "event_source": "ec2.amazonaws.com",
                "event_name": "ModifySnapshotAttribute",
                "request_parameters.createVolumePermission|exists": True,
            }
        },
        "condition": "sel_ebs",
        "tags": ["aws.ec2", "ebs", "exfiltration"],
    },
    {
        "rule_id": "CT-IDP-001",
        "title": "Cognito or IAM Identity Center Permission Tampering",
        "description": "Detects administrative modifications to Cognito user pools or SSO permission sets.",
        "severity": "high",
        "confidence": 0.87,
        "mitre_tactics": ["Persistence", "Privilege Escalation"],
        "mitre_techniques": ["Account Manipulation"],
        "selections": {
            "sel_cognito": {
                "event_source": "cognito-idp.amazonaws.com",
                "event_name|in": ["AdminAddUserToGroup", "AdminSetUserPassword", "UpdateIdentityPool"],
            },
            "sel_sso": {
                "event_source": "sso.amazonaws.com",
                "event_name|in": [
                    "CreateAccountAssignment",
                    "AttachManagedPolicyToPermissionSet",
                    "PutInlinePolicyToPermissionSet",
                ],
            },
        },
        "condition": "sel_cognito or sel_sso",
        "tags": ["aws.cognito", "aws.sso"],
    },
    {
        "rule_id": "CT-AUTH-001",
        "title": "AWS Console Login Brute-Force Burst",
        "description": "Detects repeated failed ConsoleLogin attempts from a single source IP within a sliding window.",
        "severity": "high",
        "confidence": 0.90,
        "mitre_tactics": ["Credential Access", "Initial Access"],
        "mitre_techniques": ["Brute Force"],
        "selections": {
            "sel_fail": {
                "event_name": "ConsoleLogin",
                "response_elements.ConsoleLogin": "Failure",
            }
        },
        "condition": "sel_fail",
        "threshold": {
            "group_by": ["source_ip"],
            "count": 5,
            "window_seconds": 600,
        },
        "tags": ["aws.signin", "brute-force", "threshold"],
    },
    {
        "rule_id": "CT-DISC-001",
        "title": "High-Velocity IAM or EC2 Recon Enumeration Burst",
        "description": "Detects burst reconnaissance API enumeration across IAM, STS, and EC2 discovery calls.",
        "severity": "medium",
        "confidence": 0.80,
        "mitre_tactics": ["Discovery"],
        "mitre_techniques": ["Cloud Infrastructure Discovery"],
        "selections": {
            "sel_disc": {
                "event_name|in": [
                    "ListUsers",
                    "ListRoles",
                    "ListPolicies",
                    "GetAccountAuthorizationDetails",
                    "DescribeInstances",
                    "ListBuckets",
                    "ListSecrets",
                ]
            }
        },
        "condition": "sel_disc",
        "threshold": {
            "group_by": ["principal_arn", "source_ip"],
            "count": 6,
            "window_seconds": 120,
        },
        "tags": ["aws.discovery", "threshold"],
    },
    {
        "rule_id": "CT-NET-001",
        "title": "VPC Flow Logs Deleted or Network ACL Permissive Entry",
        "description": "Detects deletion of VPC Flow Logs or weakening of Network ACL ingress controls.",
        "severity": "high",
        "confidence": 0.88,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["Impair Defenses"],
        "selections": {
            "sel_flow": {
                "event_source": "ec2.amazonaws.com",
                "event_name|in": ["DeleteFlowLogs", "DeleteNetworkAclEntry"],
            }
        },
        "condition": "sel_flow",
        "tags": ["aws.vpc", "defense-evasion"],
    },
]


def get_builtin_rules() -> list[DetectionRule]:
    """Instantiate all 24 built-in CloudTrail detection rules."""
    return [DetectionRule.from_dict(spec) for spec in BUILTIN_RULE_SPECS]


def compute_weighted_score(rule: DetectionRule, event: NormalizedEvent, event_count: int = 1) -> tuple[int, float]:
    """Compute base and context-weighted risk score (0-100) for a finding."""
    base = SEVERITY_BASE_SCORE.get(rule.severity, 25)
    bonus = 0.0
    if event.principal_type == "Root":
        bonus += 10.0
    if event.mfa_authenticated is False:
        bonus += 8.0
    if event.source_ip_class == "public":
        bonus += 4.0
    if event.user_agent_tool in {"kali", "pacu"}:
        bonus += 10.0
    if event_count > 1:
        bonus += min(10.0, float(event_count - 1) * 1.5)
    weighted = min(100.0, round((base * (0.75 + 0.25 * rule.confidence)) + bonus, 2))
    return base, weighted


class DetectionEngine:
    """Evaluates normalized CloudTrail events against declarative Sigma-style rules."""

    def __init__(
        self,
        rules: Optional[list[DetectionRule]] = None,
        suppressions: Optional[list[SuppressionRule]] = None,
    ) -> None:
        self.rules: list[DetectionRule] = list(rules) if rules is not None else get_builtin_rules()
        self.suppressions: list[SuppressionRule] = list(suppressions) if suppressions else []

    def add_rule(self, rule: DetectionRule) -> None:
        self.rules.append(rule)

    def add_suppression(self, suppression: SuppressionRule) -> None:
        self.suppressions.append(suppression)

    def _find_suppression(self, rule: DetectionRule, event: NormalizedEvent) -> Optional[SuppressionRule]:
        for sup in self.suppressions:
            if sup.matches(rule, event):
                return sup
        return None

    def _matches_rule_event(self, rule: DetectionRule, event: NormalizedEvent) -> bool:
        sel_results = {
            sel_name: _evaluate_selection(event, sel_body)
            for sel_name, sel_body in rule.selections.items()
        }
        return evaluate_boolean_condition(rule.condition, sel_results)

    def _make_finding(
        self,
        rule: DetectionRule,
        events: list[NormalizedEvent],
    ) -> DetectionFinding:
        anchor = events[-1]
        sup = self._find_suppression(rule, anchor)
        base_score, weighted_score = compute_weighted_score(rule, anchor, event_count=len(events))
        event_ids = [ev.event_id for ev in events]
        seed = f"{rule.rule_id}|{anchor.event_time}|{','.join(event_ids)}"
        finding_id = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
        summary = (
            f"{rule.title} by {anchor.principal_arn or anchor.principal_name} "
            f"from {anchor.source_ip or 'unknown'} ({len(events)} event(s))."
        )
        return DetectionFinding(
            finding_id=finding_id,
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            base_score=base_score,
            weighted_score=weighted_score,
            confidence=rule.confidence,
            mitre_tactics=list(rule.mitre_tactics),
            mitre_techniques=list(rule.mitre_techniques),
            event_time=anchor.event_time,
            account_id=anchor.recipient_account_id,
            aws_region=anchor.aws_region,
            principal_arn=anchor.principal_arn,
            principal_type=anchor.principal_type,
            source_ip=anchor.source_ip,
            event_name=anchor.event_name,
            event_source=anchor.event_source,
            matched_event_ids=event_ids,
            event_count=len(events),
            suppressed=sup is not None,
            suppression_id=sup.suppression_id if sup else "",
            suppression_reason=sup.reason if sup else "",
            summary=summary,
        )

    def evaluate(
        self,
        events: list[NormalizedEvent],
        include_suppressed: bool = False,
    ) -> list[DetectionFinding]:
        """Evaluate all enabled rules over a chronologically sorted event stream."""
        ordered = sorted(events, key=lambda e: (e.event_timestamp, e.event_id))
        findings: list[DetectionFinding] = []

        # Sliding windows for threshold rules: rule_id -> group_key -> deque[NormalizedEvent]
        windows: dict[str, dict[tuple[str, ...], deque[NormalizedEvent]]] = defaultdict(
            lambda: defaultdict(deque)
        )
        last_emitted_ts: dict[tuple[str, tuple[str, ...]], float] = {}

        for rule in self.rules:
            if not rule.enabled:
                continue
            for ev in ordered:
                if not self._matches_rule_event(rule, ev):
                    continue
                if rule.threshold is None:
                    finding = self._make_finding(rule, [ev])
                    if include_suppressed or not finding.suppressed:
                        findings.append(finding)
                else:
                    key_parts: list[str] = []
                    for grp_field in rule.threshold.group_by:
                        _, val = extract_field(ev, grp_field)
                        key_parts.append(str(val or ""))
                    group_key = tuple(key_parts)
                    dq = windows[rule.rule_id][group_key]
                    dq.append(ev)
                    cutoff = ev.event_timestamp - rule.threshold.window_seconds
                    while dq and dq[0].event_timestamp < cutoff:
                        dq.popleft()
                    if len(dq) >= rule.threshold.count:
                        emit_key = (rule.rule_id, group_key)
                        prev_emit = last_emitted_ts.get(emit_key)
                        if prev_emit is None or (ev.event_timestamp - prev_emit) >= rule.threshold.window_seconds:
                            finding = self._make_finding(rule, list(dq))
                            last_emitted_ts[emit_key] = ev.event_timestamp
                            if include_suppressed or not finding.suppressed:
                                findings.append(finding)

        findings.sort(key=lambda f: (f.event_time, -f.weighted_score, f.rule_id))
        return findings
