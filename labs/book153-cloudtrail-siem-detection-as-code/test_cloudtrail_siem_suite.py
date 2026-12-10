"""Comprehensive unit test suite for Book153 CloudTrail SIEM & DaC Suite.

Covers:
  - cloudtrail_normalizer (parsing, gzip, principal/IP/UA classification, digest chain)
  - detection_rule_engine (all 24 built-in rules, operators, boolean parser, thresholds, suppressions, schema validation)
  - timeline_reconstructor (single-account & 3-account AssumeRole pivots, Kill-Chain, Blast Radius, JSON/Markdown)
  - cloudtrail_siem_cli (all 5 subcommands, OASIS SARIF 2.1.0 structure, CI gate exit codes)
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cloudtrail_normalizer import (
    NormalizedEvent,
    classify_principal,
    classify_source_ip,
    fingerprint_user_agent,
    load_and_normalize,
    load_cloudtrail_records,
    normalize_record,
    parse_utc_timestamp,
    sha256_file,
    verify_digest_chain,
)
from cloudtrail_siem_cli import build_sarif_report, exceeds_fail_threshold, main as cli_main
from detection_rule_engine import (
    BUILTIN_RULE_SPECS,
    DetectionEngine,
    DetectionRule,
    SuppressionRule,
    compute_weighted_score,
    evaluate_boolean_condition,
    extract_field,
    get_builtin_rules,
    load_rules_from_json,
    validate_rule_dict,
    validate_ruleset,
)
from timeline_reconstructor import TimelineReconstructor


def make_raw_event(
    event_name: str = "DescribeInstances",
    event_source: str = "ec2.amazonaws.com",
    event_time: str = "2026-06-01T10:00:00Z",
    account_id: str = "111111111111",
    region: str = "us-east-1",
    principal_type: str = "IAMUser",
    principal_arn: str = "arn:aws:iam::111111111111:user/alice",
    source_ip: str = "203.0.113.10",
    user_agent: str = "aws-cli/2.15.0 Python/3.11.6",
    mfa: bool | None = True,
    access_key_id: str = "AKIAEXAMPLE1111",
    request_parameters: dict | None = None,
    response_elements: dict | None = None,
    additional_event_data: dict | None = None,
    error_code: str = "",
    event_type: str = "AwsApiCall",
    event_id: str = "",
    session_issuer_arn: str = "",
) -> dict:
    ui: dict = {
        "type": principal_type,
        "arn": principal_arn,
        "accountId": account_id,
        "accessKeyId": access_key_id,
    }
    if principal_type == "IAMUser":
        ui["userName"] = principal_arn.rsplit("/", 1)[-1]
    if mfa is not None or session_issuer_arn:
        sc: dict = {"attributes": {}}
        if mfa is not None:
            sc["attributes"]["mfaAuthenticated"] = "true" if mfa else "false"
        if session_issuer_arn:
            sc["sessionIssuer"] = {
                "type": "Role",
                "arn": session_issuer_arn,
                "accountId": account_id,
            }
        ui["sessionContext"] = sc
    rec: dict = {
        "eventVersion": "1.09",
        "eventID": event_id or f"evt-{event_name}-{event_time}",
        "eventTime": event_time,
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "recipientAccountId": account_id,
        "userIdentity": ui,
        "eventType": event_type,
        "requestParameters": request_parameters or {},
        "responseElements": response_elements or {},
        "additionalEventData": additional_event_data or {},
    }
    if error_code:
        rec["errorCode"] = error_code
    return rec


def make_event(**kwargs) -> NormalizedEvent:
    return normalize_record(make_raw_event(**kwargs))


def run_cli_capture(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = cli_main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestCloudTrailNormalizer(unittest.TestCase):
    """Tests for normalization, parsing, classification, and SHA-256 digest chain verification."""

    def test_parse_utc_timestamp_z_suffix(self) -> None:
        iso, ts = parse_utc_timestamp("2026-06-01T12:30:45Z")
        self.assertEqual(iso, "2026-06-01T12:30:45Z")
        self.assertGreater(ts, 0)

    def test_parse_utc_timestamp_offset_conversion(self) -> None:
        iso, _ = parse_utc_timestamp("2026-06-01T14:30:45+02:00")
        self.assertEqual(iso, "2026-06-01T12:30:45Z")

    def test_parse_utc_timestamp_fractional_seconds(self) -> None:
        iso, _ = parse_utc_timestamp("2026-06-01T12:30:45.123456Z")
        self.assertEqual(iso, "2026-06-01T12:30:45Z")

    def test_parse_utc_timestamp_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_utc_timestamp("")

    def test_classify_principal_root(self) -> None:
        res = classify_principal({"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"})
        self.assertEqual(res["principal_type"], "Root")
        self.assertEqual(res["principal_name"], "root")

    def test_classify_principal_iam_user(self) -> None:
        res = classify_principal({"type": "IAMUser", "userName": "bob", "arn": "arn:aws:iam::111111111111:user/bob"})
        self.assertEqual(res["principal_type"], "IAMUser")
        self.assertEqual(res["principal_name"], "bob")

    def test_classify_principal_assumed_role_and_session(self) -> None:
        res = classify_principal(
            {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::222222222222:assumed-role/AdminRole/session-1",
                "sessionContext": {
                    "attributes": {"mfaAuthenticated": "true"},
                    "sessionIssuer": {
                        "type": "Role",
                        "arn": "arn:aws:iam::222222222222:role/AdminRole",
                        "accountId": "222222222222",
                    },
                },
            }
        )
        self.assertEqual(res["principal_type"], "AssumedRole")
        self.assertTrue(res["mfa_authenticated"])
        self.assertEqual(res["session_issuer_arn"], "arn:aws:iam::222222222222:role/AdminRole")
        self.assertEqual(res["principal_account_id"], "222222222222")

    def test_classify_principal_aws_service(self) -> None:
        res = classify_principal({"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"})
        self.assertEqual(res["principal_type"], "AWSService")
        self.assertEqual(res["principal_name"], "autoscaling.amazonaws.com")

    def test_classify_principal_federated_user(self) -> None:
        res = classify_principal({"type": "WebIdentityUser", "arn": "arn:aws:sts::111111111111:federated-user/oidc"})
        self.assertEqual(res["principal_type"], "FederatedUser")
        self.assertEqual(res["principal_name"], "oidc")

    def test_classify_principal_mfa_from_additional_event_data(self) -> None:
        raw = make_raw_event(event_name="ConsoleLogin", mfa=None, additional_event_data={"MFAUsed": "No"})
        ev = normalize_record(raw)
        self.assertIs(ev.mfa_authenticated, False)

    def test_classify_source_ip_private(self) -> None:
        self.assertEqual(classify_source_ip("10.20.30.40"), "private")
        self.assertEqual(classify_source_ip("192.168.1.5"), "private")

    def test_classify_source_ip_loopback(self) -> None:
        self.assertEqual(classify_source_ip("127.0.0.1"), "loopback")
        self.assertEqual(classify_source_ip("::1"), "loopback")

    def test_classify_source_ip_public(self) -> None:
        self.assertEqual(classify_source_ip("8.8.8.8"), "public")

    def test_classify_source_ip_aws_service(self) -> None:
        self.assertEqual(classify_source_ip("cloudformation.amazonaws.com"), "aws_service")
        self.assertEqual(classify_source_ip("AWS Internal"), "aws_service")

    def test_classify_source_ip_unknown(self) -> None:
        self.assertEqual(classify_source_ip(""), "unknown")
        self.assertEqual(classify_source_ip("not-an-ip"), "unknown")

    def test_fingerprint_user_agent_variants(self) -> None:
        self.assertEqual(fingerprint_user_agent("aws-cli/2.15.0 Python/3.11"), "aws-cli")
        self.assertEqual(fingerprint_user_agent("Boto3/1.34.0 md/Botocore"), "boto3")
        self.assertEqual(fingerprint_user_agent("APN/1.0 HashiCorp/1.0 Terraform/1.8.0"), "terraform")
        self.assertEqual(fingerprint_user_agent("console.amazonaws.com"), "console")
        self.assertEqual(fingerprint_user_agent("Mozilla/5.0 (X11; Linux x86_64; Kali)"), "kali")
        self.assertEqual(fingerprint_user_agent("Pacu/1.5.0 aws-sdk"), "pacu")
        self.assertEqual(fingerprint_user_agent("aws-sdk-go-v2/1.25"), "sdk")
        self.assertEqual(fingerprint_user_agent("guardduty.amazonaws.com"), "aws-service")
        self.assertEqual(fingerprint_user_agent(""), "unknown")

    def test_load_records_json_wrapper_jsonl_and_gzip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev1 = make_raw_event(event_id="e1", event_time="2026-06-01T10:00:00Z")
            ev2 = make_raw_event(event_id="e2", event_time="2026-06-01T10:01:00Z")
            ev3 = make_raw_event(event_id="e3", event_time="2026-06-01T10:02:00Z")

            (root / "a.json").write_text(json.dumps({"Records": [ev1]}), encoding="utf-8")
            (root / "b.jsonl").write_text(json.dumps(ev2) + "\n", encoding="utf-8")
            with gzip.open(root / "c.json.gz", "wt", encoding="utf-8") as gz:
                gz.write(json.dumps({"Records": [ev3]}))

            records = load_cloudtrail_records(root)
            self.assertEqual(len(records), 3)
            normalized = load_and_normalize(root)
            self.assertEqual([e.event_id for e in normalized], ["e1", "e2", "e3"])

    def test_load_records_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_cloudtrail_records("/nonexistent/path/cloudtrail.json")

    def test_load_records_malformed_jsonl_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text('{"eventName": "Ok"}\n{broken json\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_cloudtrail_records(bad)

    def _create_digest_chain(self, root: Path) -> tuple[list[Path], list[Path]]:
        logs_dir = root / "logs"
        digests_dir = root / "digests"
        logs_dir.mkdir()
        digests_dir.mkdir()

        log1 = logs_dir / "log1.json.gz"
        log2 = logs_dir / "log2.json.gz"
        with gzip.open(log1, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({"Records": [make_raw_event(event_id="l1")]}))
        with gzip.open(log2, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps({"Records": [make_raw_event(event_id="l2")]}))

        d1_path = digests_dir / "digest_1.json"
        d1 = {
            "digestStartTime": "2026-06-01T09:00:00Z",
            "digestEndTime": "2026-06-01T10:00:00Z",
            "previousDigestHashValue": "",
            "previousDigestS3Object": "",
            "logFiles": [{"s3Object": "log1.json.gz", "hashValue": sha256_file(log1)}],
        }
        d1_path.write_text(json.dumps(d1), encoding="utf-8")

        d2_path = digests_dir / "digest_2.json"
        d2 = {
            "digestStartTime": "2026-06-01T10:00:00Z",
            "digestEndTime": "2026-06-01T11:00:00Z",
            "previousDigestHashValue": sha256_file(d1_path),
            "previousDigestS3Object": "digest_1.json",
            "logFiles": [{"s3Object": "log2.json.gz", "hashValue": sha256_file(log2)}],
        }
        d2_path.write_text(json.dumps(d2), encoding="utf-8")
        return [d1_path, d2_path], [log1, log2]

    def test_verify_digest_chain_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digests, _ = self._create_digest_chain(Path(tmp))
            res = verify_digest_chain(digests, log_base_dir=Path(tmp) / "logs")
            self.assertTrue(res.valid)
            self.assertEqual(res.digests_checked, 2)
            self.assertEqual(res.log_files_checked, 2)
            self.assertEqual(len(res.issues), 0)

    def test_verify_digest_chain_detects_log_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digests, logs = self._create_digest_chain(Path(tmp))
            logs[1].write_bytes(b"tampered-content")
            res = verify_digest_chain(digests, log_base_dir=Path(tmp) / "logs")
            self.assertFalse(res.valid)
            self.assertTrue(any(i.code == "LOG_HASH_MISMATCH" for i in res.issues))

    def test_verify_digest_chain_detects_missing_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digests, logs = self._create_digest_chain(Path(tmp))
            logs[0].unlink()
            res = verify_digest_chain(digests, log_base_dir=Path(tmp) / "logs")
            self.assertFalse(res.valid)
            self.assertTrue(any(i.code == "MISSING_LOG_FILE" for i in res.issues))

    def test_verify_digest_chain_detects_hash_chain_break(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digests, _ = self._create_digest_chain(Path(tmp))
            d2 = json.loads(digests[1].read_text(encoding="utf-8"))
            d2["previousDigestHashValue"] = "0" * 64
            digests[1].write_text(json.dumps(d2), encoding="utf-8")
            res = verify_digest_chain(digests, log_base_dir=Path(tmp) / "logs")
            self.assertFalse(res.valid)
            self.assertTrue(any(i.code == "DIGEST_HASH_MISMATCH" for i in res.issues))

    def test_verify_digest_chain_detects_timestamp_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digests, _ = self._create_digest_chain(Path(tmp))
            # Pass digests in reversed order with preserve_order=True
            res = verify_digest_chain([digests[1], digests[0]], log_base_dir=Path(tmp) / "logs", preserve_order=True)
            self.assertFalse(res.valid)
            self.assertTrue(any(i.code == "TIMESTAMP_ROLLBACK" for i in res.issues))

    def test_verify_digest_chain_detects_internal_inverted_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d_bad = Path(tmp) / "bad_window.json"
            d_bad.write_text(
                json.dumps(
                    {
                        "digestStartTime": "2026-06-01T12:00:00Z",
                        "digestEndTime": "2026-06-01T11:00:00Z",
                        "logFiles": [],
                    }
                ),
                encoding="utf-8",
            )
            res = verify_digest_chain([d_bad])
            self.assertFalse(res.valid)
            self.assertTrue(any(i.code == "TIMESTAMP_ROLLBACK" for i in res.issues))

    def test_verify_digest_chain_empty_list(self) -> None:
        res = verify_digest_chain([])
        self.assertFalse(res.valid)
        self.assertEqual(res.issues[0].code, "EMPTY_DIGEST_CHAIN")

    def test_verify_digest_chain_missing_digest_file(self) -> None:
        res = verify_digest_chain(["/nonexistent/digest.json"])
        self.assertFalse(res.valid)
        self.assertEqual(res.issues[0].code, "MISSING_DIGEST_FILE")


class TestDetectionRuleEngine(unittest.TestCase):
    """Tests for all 24 built-in rules, operators, boolean parser, thresholds, suppressions, and schema validation."""

    def setUp(self) -> None:
        self.engine = DetectionEngine()

    def _rule_ids(self, events: list[NormalizedEvent]) -> set[str]:
        return {f.rule_id for f in self.engine.evaluate(events)}

    def test_builtin_rules_count_at_least_24(self) -> None:
        rules = get_builtin_rules()
        self.assertGreaterEqual(len(rules), 24)

    def test_ct_iam_001_root_positive_and_negative(self) -> None:
        ev_pos = make_event(principal_type="Root", principal_arn="arn:aws:iam::111111111111:root")
        ev_neg = make_event(principal_type="IAMUser")
        self.assertIn("CT-IAM-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-001", self._rule_ids([ev_neg]))

    def test_ct_iam_002_console_no_mfa_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="signin.amazonaws.com",
            event_name="ConsoleLogin",
            mfa=False,
            response_elements={"ConsoleLogin": "Success"},
        )
        ev_neg = make_event(
            event_source="signin.amazonaws.com",
            event_name="ConsoleLogin",
            mfa=True,
            response_elements={"ConsoleLogin": "Success"},
        )
        self.assertIn("CT-IAM-002", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-002", self._rule_ids([ev_neg]))

    def test_ct_log_001_cloudtrail_stop_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="cloudtrail.amazonaws.com", event_name="StopLogging")
        ev_neg = make_event(event_source="cloudtrail.amazonaws.com", event_name="StartLogging")
        self.assertIn("CT-LOG-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-LOG-001", self._rule_ids([ev_neg]))

    def test_ct_log_002_cloudtrail_update_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="cloudtrail.amazonaws.com", event_name="UpdateTrail")
        ev_neg = make_event(event_source="cloudtrail.amazonaws.com", event_name="DescribeTrails")
        self.assertIn("CT-LOG-002", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-LOG-002", self._rule_ids([ev_neg]))

    def test_ct_sec_001_guardduty_disable_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="guardduty.amazonaws.com",
            event_name="UpdateDetector",
            request_parameters={"detectorId": "det-1", "enable": False},
        )
        ev_neg = make_event(
            event_source="guardduty.amazonaws.com",
            event_name="UpdateDetector",
            request_parameters={"detectorId": "det-1", "enable": True},
        )
        self.assertIn("CT-SEC-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-SEC-001", self._rule_ids([ev_neg]))

    def test_ct_sec_002_securityhub_disable_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="securityhub.amazonaws.com", event_name="DisableSecurityHub")
        ev_neg = make_event(event_source="securityhub.amazonaws.com", event_name="GetFindings")
        self.assertIn("CT-SEC-002", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-SEC-002", self._rule_ids([ev_neg]))

    def test_ct_iam_003_create_access_key_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="iam.amazonaws.com", event_name="CreateAccessKey")
        ev_neg = make_event(
            event_source="iam.amazonaws.com", event_name="CreateAccessKey", error_code="AccessDenied"
        )
        self.assertIn("CT-IAM-003", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-003", self._rule_ids([ev_neg]))

    def test_ct_iam_004_attach_admin_policy_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="iam.amazonaws.com",
            event_name="AttachUserPolicy",
            request_parameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        )
        ev_neg = make_event(
            event_source="iam.amazonaws.com",
            event_name="AttachUserPolicy",
            request_parameters={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        )
        self.assertIn("CT-IAM-004", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-004", self._rule_ids([ev_neg]))

    def test_ct_iam_005_inline_policy_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="iam.amazonaws.com", event_name="PutUserPolicy")
        ev_neg = make_event(event_source="iam.amazonaws.com", event_name="GetUserPolicy")
        self.assertIn("CT-IAM-005", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-005", self._rule_ids([ev_neg]))

    def test_ct_iam_006_trust_policy_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="iam.amazonaws.com", event_name="UpdateAssumeRolePolicy")
        ev_neg = make_event(event_source="iam.amazonaws.com", event_name="GetRole")
        self.assertIn("CT-IAM-006", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-006", self._rule_ids([ev_neg]))

    def test_ct_iam_007_lambda_passrole_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="lambda.amazonaws.com",
            event_name="CreateFunction20150331",
            request_parameters={"functionName": "fn1", "role": "arn:aws:iam::111111111111:role/Admin"},
        )
        ev_neg = make_event(
            event_source="lambda.amazonaws.com",
            event_name="ListFunctions20150331",
        )
        self.assertIn("CT-IAM-007", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-007", self._rule_ids([ev_neg]))

    def test_ct_iam_008_ec2_instance_profile_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="ec2.amazonaws.com",
            event_name="RunInstances",
            request_parameters={"iamInstanceProfile": {"name": "ProdAdminProfile"}},
        )
        ev_neg = make_event(event_source="ec2.amazonaws.com", event_name="RunInstances", request_parameters={})
        self.assertIn("CT-IAM-008", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-IAM-008", self._rule_ids([ev_neg]))

    def test_ct_sts_001_assume_role_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="sts.amazonaws.com",
            event_name="AssumeRole",
            request_parameters={"roleArn": "arn:aws:iam::222222222222:role/CrossAcctAdmin"},
        )
        ev_neg = make_event(
            event_source="sts.amazonaws.com",
            event_name="AssumeRole",
            principal_type="AWSService",
            request_parameters={"roleArn": "arn:aws:iam::222222222222:role/ServiceRole"},
        )
        self.assertIn("CT-STS-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-STS-001", self._rule_ids([ev_neg]))

    def test_ct_kms_001_schedule_deletion_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="kms.amazonaws.com", event_name="ScheduleKeyDeletion")
        ev_neg = make_event(event_source="kms.amazonaws.com", event_name="DescribeKey")
        self.assertIn("CT-KMS-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-KMS-001", self._rule_ids([ev_neg]))

    def test_ct_s3_001_public_bucket_policy_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="s3.amazonaws.com",
            event_name="PutBucketPolicy",
            request_parameters={
                "bucketName": "prod-data",
                "bucketPolicy": '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}',
            },
        )
        ev_neg = make_event(
            event_source="s3.amazonaws.com",
            event_name="PutBucketPolicy",
            request_parameters={
                "bucketName": "prod-data",
                "bucketPolicy": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111111111111"}}]}',
            },
        )
        self.assertIn("CT-S3-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-S3-001", self._rule_ids([ev_neg]))

    def test_ct_s3_002_delete_encryption_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="s3.amazonaws.com", event_name="DeleteBucketEncryption")
        ev_neg = make_event(event_source="s3.amazonaws.com", event_name="GetBucketEncryption")
        self.assertIn("CT-S3-002", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-S3-002", self._rule_ids([ev_neg]))

    def test_ct_ec2_001_sg_open_ssh_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="ec2.amazonaws.com",
            event_name="AuthorizeSecurityGroupIngress",
            request_parameters={
                "groupId": "sg-12345",
                "ipPermissions": {"items": [{"fromPort": 22, "toPort": 22, "ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]},
            },
        )
        ev_neg = make_event(
            event_source="ec2.amazonaws.com",
            event_name="AuthorizeSecurityGroupIngress",
            request_parameters={
                "groupId": "sg-12345",
                "ipPermissions": {"items": [{"fromPort": 443, "toPort": 443, "ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]},
            },
        )
        self.assertIn("CT-EC2-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-EC2-001", self._rule_ids([ev_neg]))

    def test_ct_sec_003_bulk_secrets_positive_and_negative(self) -> None:
        burst = [
            make_event(
                event_id=f"sec-{i}",
                event_source="secretsmanager.amazonaws.com",
                event_name="GetSecretValue",
                event_time=f"2026-06-01T10:00:0{i}Z",
            )
            for i in range(5)
        ]
        self.assertIn("CT-SEC-003", self._rule_ids(burst))
        self.assertNotIn("CT-SEC-003", self._rule_ids(burst[:4]))

    def test_ct_ssm_001_send_command_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="ssm.amazonaws.com", event_name="SendCommand")
        ev_neg = make_event(event_source="ssm.amazonaws.com", event_name="ListCommands")
        self.assertIn("CT-SSM-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-SSM-001", self._rule_ids([ev_neg]))

    def test_ct_ebs_001_modify_snapshot_positive_and_negative(self) -> None:
        ev_pos = make_event(
            event_source="ec2.amazonaws.com",
            event_name="ModifySnapshotAttribute",
            request_parameters={"snapshotId": "snap-1", "createVolumePermission": {"add": [{"userId": "999999999999"}]}},
        )
        ev_neg = make_event(event_source="ec2.amazonaws.com", event_name="DescribeSnapshots")
        self.assertIn("CT-EBS-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-EBS-001", self._rule_ids([ev_neg]))

    def test_ct_idp_001_cognito_and_sso_positive_and_negative(self) -> None:
        ev_cog = make_event(event_source="cognito-idp.amazonaws.com", event_name="AdminAddUserToGroup")
        ev_sso = make_event(event_source="sso.amazonaws.com", event_name="CreateAccountAssignment")
        ev_neg = make_event(event_source="sso.amazonaws.com", event_name="ListPermissionSets")
        self.assertIn("CT-IDP-001", self._rule_ids([ev_cog]))
        self.assertIn("CT-IDP-001", self._rule_ids([ev_sso]))
        self.assertNotIn("CT-IDP-001", self._rule_ids([ev_neg]))

    def test_ct_auth_001_console_bruteforce_positive_and_negative(self) -> None:
        fails = [
            make_event(
                event_id=f"bf-{i}",
                event_source="signin.amazonaws.com",
                event_name="ConsoleLogin",
                event_time=f"2026-06-01T10:0{i}:00Z",
                response_elements={"ConsoleLogin": "Failure"},
            )
            for i in range(5)
        ]
        self.assertIn("CT-AUTH-001", self._rule_ids(fails))
        self.assertNotIn("CT-AUTH-001", self._rule_ids(fails[:3]))

    def test_ct_disc_001_recon_burst_positive_and_negative(self) -> None:
        calls = ["ListUsers", "ListRoles", "ListPolicies", "DescribeInstances", "ListBuckets", "ListSecrets"]
        evs = [
            make_event(event_id=f"d-{i}", event_name=name, event_time=f"2026-06-01T10:00:1{i}Z")
            for i, name in enumerate(calls)
        ]
        self.assertIn("CT-DISC-001", self._rule_ids(evs))
        self.assertNotIn("CT-DISC-001", self._rule_ids(evs[:4]))

    def test_ct_net_001_delete_flow_logs_positive_and_negative(self) -> None:
        ev_pos = make_event(event_source="ec2.amazonaws.com", event_name="DeleteFlowLogs")
        ev_neg = make_event(event_source="ec2.amazonaws.com", event_name="DescribeFlowLogs")
        self.assertIn("CT-NET-001", self._rule_ids([ev_pos]))
        self.assertNotIn("CT-NET-001", self._rule_ids([ev_neg]))

    def test_threshold_window_expiry_prevents_false_alert(self) -> None:
        # 5 GetSecretValue events spaced 10 minutes apart (window is 300s) should NOT trigger
        spread = [
            make_event(
                event_id=f"sp-{i}",
                event_source="secretsmanager.amazonaws.com",
                event_name="GetSecretValue",
                event_time=f"2026-06-01T1{i}:00:00Z",
            )
            for i in range(5)
        ]
        self.assertNotIn("CT-SEC-003", self._rule_ids(spread))

    def test_threshold_group_by_isolation(self) -> None:
        # 3 failed logins from IP A + 3 from IP B should not trigger count=5 per IP
        evs = [
            make_event(
                event_id=f"a-{i}",
                event_name="ConsoleLogin",
                source_ip="198.51.100.1",
                event_time=f"2026-06-01T10:00:0{i}Z",
                response_elements={"ConsoleLogin": "Failure"},
            )
            for i in range(3)
        ] + [
            make_event(
                event_id=f"b-{i}",
                event_name="ConsoleLogin",
                source_ip="198.51.100.2",
                event_time=f"2026-06-01T10:00:0{i}Z",
                response_elements={"ConsoleLogin": "Failure"},
            )
            for i in range(3)
        ]
        self.assertNotIn("CT-AUTH-001", self._rule_ids(evs))

    def test_custom_rule_operators_all_supported(self) -> None:
        rule = DetectionRule.from_dict(
            {
                "rule_id": "CUST-001",
                "title": "Custom Operator Matrix",
                "description": "Tests cidr, startswith, endswith, regex, not_in, exists, gte.",
                "severity": "medium",
                "confidence": 0.9,
                "mitre_tactics": ["Discovery"],
                "mitre_techniques": ["Cloud Infrastructure Discovery"],
                "selections": {
                    "s1": {
                        "source_ip|cidr": "203.0.113.0/24",
                        "principal_arn|startswith": "arn:aws:iam::111111111111:",
                        "principal_arn|endswith": "/alice",
                        "user_agent|regex": r"aws-cli/2\.\d+",
                        "aws_region|not_in": ["ap-south-1"],
                        "request_parameters.maxItems|gte": 50,
                        "request_parameters.filter|exists": True,
                    }
                },
                "condition": "s1",
            }
        )
        eng = DetectionEngine(rules=[rule])
        ev = make_event(
            source_ip="203.0.113.42",
            request_parameters={"maxItems": 100, "filter": "all"},
        )
        findings = eng.evaluate([ev])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "CUST-001")

    def test_custom_rule_operator_lt_gt_lte_ne(self) -> None:
        rule = DetectionRule.from_dict(
            {
                "rule_id": "CUST-002",
                "title": "Numeric Boundaries",
                "description": "Tests gt, lt, lte, ne.",
                "severity": "low",
                "confidence": 0.7,
                "mitre_tactics": ["Discovery"],
                "mitre_techniques": ["Cloud Infrastructure Discovery"],
                "selections": {
                    "s1": {
                        "request_parameters.count|gt": 1,
                        "request_parameters.count|lt": 10,
                        "request_parameters.count|lte": 5,
                        "event_name|ne": "IgnoredEvent",
                    }
                },
                "condition": "s1",
            }
        )
        eng = DetectionEngine(rules=[rule])
        self.assertEqual(len(eng.evaluate([make_event(request_parameters={"count": 5})])), 1)
        self.assertEqual(len(eng.evaluate([make_event(request_parameters={"count": 6})])), 0)

    def test_boolean_condition_precedence_and_parentheses(self) -> None:
        self.assertTrue(evaluate_boolean_condition("a or b and c", {"a": True, "b": False, "c": False}))
        self.assertFalse(evaluate_boolean_condition("(a or b) and c", {"a": True, "b": False, "c": False}))
        self.assertTrue(evaluate_boolean_condition("a and not b", {"a": True, "b": False}))

    def test_boolean_condition_invalid_raises(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_boolean_condition("a and unknown_sel", {"a": True})
        with self.assertRaises(ValueError):
            evaluate_boolean_condition("(a and b", {"a": True, "b": True})

    def test_extract_field_nested_list_and_raw_fallback(self) -> None:
        ev = make_event(request_parameters={"items": [{"port": 22}, {"port": 443}]})
        ok, ports = extract_field(ev, "request_parameters.items.port")
        self.assertTrue(ok)
        self.assertEqual(ports, [22, 443])
        ok2, ver = extract_field(ev, "eventVersion")
        self.assertTrue(ok2)
        self.assertEqual(ver, "1.09")

    def test_suppression_by_account_principal_cidr_and_time(self) -> None:
        sup = SuppressionRule(
            suppression_id="SUP-001",
            reason="Approved break-glass audit window",
            owner="cloud-sec",
            rule_ids=["CT-IAM-003"],
            account_ids=["111111111111"],
            principal_arns=["arn:aws:iam::111111111111:user/ci-*"],
            source_ips=["203.0.113.0/24"],
            start_time="2026-06-01T09:00:00Z",
            end_time="2026-06-01T12:00:00Z",
        )
        eng = DetectionEngine(suppressions=[sup])
        ev = make_event(
            event_source="iam.amazonaws.com",
            event_name="CreateAccessKey",
            principal_arn="arn:aws:iam::111111111111:user/ci-deployer",
            source_ip="203.0.113.99",
            event_time="2026-06-01T10:30:00Z",
        )
        self.assertEqual(len(eng.evaluate([ev], include_suppressed=False)), 0)
        all_f = eng.evaluate([ev], include_suppressed=True)
        self.assertEqual(len(all_f), 1)
        self.assertTrue(all_f[0].suppressed)
        self.assertEqual(all_f[0].suppression_id, "SUP-001")
        self.assertEqual(all_f[0].suppression_reason, "Approved break-glass audit window")

    def test_suppression_expired_window_does_not_suppress(self) -> None:
        sup = SuppressionRule(
            suppression_id="SUP-EXP",
            reason="Expired maintenance",
            rule_ids=["CT-IAM-003"],
            end_time="2026-06-01T08:00:00Z",
        )
        eng = DetectionEngine(suppressions=[sup])
        ev = make_event(
            event_source="iam.amazonaws.com",
            event_name="CreateAccessKey",
            event_time="2026-06-01T10:30:00Z",
        )
        self.assertEqual(len(eng.evaluate([ev])), 1)

    def test_weighted_score_amplifies_root_no_mfa_and_pacu(self) -> None:
        rule = get_builtin_rules()[0]
        ev_low = make_event(principal_type="IAMUser", mfa=True, source_ip="10.0.0.1", user_agent="aws-cli/2")
        ev_high = make_event(
            principal_type="Root",
            principal_arn="arn:aws:iam::111111111111:root",
            mfa=False,
            source_ip="198.51.100.5",
            user_agent="Pacu/1.5",
        )
        _, s_low = compute_weighted_score(rule, ev_low)
        _, s_high = compute_weighted_score(rule, ev_high)
        self.assertGreater(s_high, s_low)
        self.assertLessEqual(s_high, 100.0)

    def test_validate_ruleset_builtin_passes(self) -> None:
        report = validate_ruleset(BUILTIN_RULE_SPECS)
        self.assertTrue(report["valid"])
        self.assertEqual(report["rule_count"], 24)
        self.assertEqual(report["errors"], [])

    def test_validate_rule_detects_errors(self) -> None:
        bad_rule = {
            "rule_id": "BAD-1",
            "title": "Bad",
            "description": "Bad",
            "severity": "extreme",
            "confidence": 1.5,
            "selections": {"s1": {"event_name|bogus": "X"}},
            "condition": "s1 and missing_sel",
            "threshold": {"group_by": [], "count": 1, "window_seconds": 0},
        }
        errs = validate_rule_dict(bad_rule)
        self.assertGreaterEqual(len(errs), 5)

    def test_validate_ruleset_detects_duplicate_ids(self) -> None:
        dup = [BUILTIN_RULE_SPECS[0], BUILTIN_RULE_SPECS[0]]
        report = validate_ruleset(dup)
        self.assertFalse(report["valid"])
        self.assertTrue(any("Duplicate rule_id" in e for e in report["errors"]))

    def test_load_rules_from_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "custom.json"
            p.write_text(json.dumps({"rules": [BUILTIN_RULE_SPECS[0]]}), encoding="utf-8")
            loaded = load_rules_from_json(p)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].rule_id, "CT-IAM-001")


class TestTimelineReconstructor(unittest.TestCase):
    """Tests for cross-account pivot graph, Kill-Chain mapping, blast radius, and export formats."""

    def _three_account_chain_events(self) -> list[NormalizedEvent]:
        return [
            make_event(
                event_id="ev-1",
                event_time="2026-06-01T10:00:00Z",
                account_id="111111111111",
                region="us-east-1",
                event_source="signin.amazonaws.com",
                event_name="ConsoleLogin",
                principal_arn="arn:aws:iam::111111111111:user/dev",
                mfa=False,
                access_key_id="AKIA1111",
                response_elements={"ConsoleLogin": "Success"},
            ),
            make_event(
                event_id="ev-2",
                event_time="2026-06-01T10:02:00Z",
                account_id="111111111111",
                region="us-east-1",
                event_source="sts.amazonaws.com",
                event_name="AssumeRole",
                principal_arn="arn:aws:iam::111111111111:user/dev",
                access_key_id="AKIA1111",
                request_parameters={
                    "roleArn": "arn:aws:iam::222222222222:role/SecurityJumpRole",
                    "roleSessionName": "jump1",
                },
                response_elements={"credentials": {"accessKeyId": "ASIA2222"}},
            ),
            make_event(
                event_id="ev-3",
                event_time="2026-06-01T10:05:00Z",
                account_id="222222222222",
                region="us-west-2",
                event_source="sts.amazonaws.com",
                event_name="AssumeRole",
                principal_type="AssumedRole",
                principal_arn="arn:aws:sts::222222222222:assumed-role/SecurityJumpRole/jump1",
                access_key_id="ASIA2222",
                request_parameters={
                    "roleArn": "arn:aws:iam::333333333333:role/ProdBreakGlassAdmin",
                    "roleSessionName": "prod-pivot",
                },
                response_elements={"credentials": {"accessKeyId": "ASIA3333"}},
            ),
            make_event(
                event_id="ev-4",
                event_time="2026-06-01T10:08:00Z",
                account_id="333333333333",
                region="eu-west-1",
                event_source="cloudtrail.amazonaws.com",
                event_name="StopLogging",
                principal_type="AssumedRole",
                principal_arn="arn:aws:sts::333333333333:assumed-role/ProdBreakGlassAdmin/prod-pivot",
                access_key_id="ASIA3333",
                request_parameters={"name": "org-master-trail"},
            ),
            make_event(
                event_id="ev-5",
                event_time="2026-06-01T10:10:00Z",
                account_id="333333333333",
                region="eu-west-1",
                event_source="kms.amazonaws.com",
                event_name="ScheduleKeyDeletion",
                principal_type="AssumedRole",
                principal_arn="arn:aws:sts::333333333333:assumed-role/ProdBreakGlassAdmin/prod-pivot",
                access_key_id="ASIA3333",
                request_parameters={"keyId": "arn:aws:kms:eu-west-1:333333333333:key/abc-123"},
            ),
        ]

    def test_three_account_assume_role_chain_tracking(self) -> None:
        events = self._three_account_chain_events()
        findings = DetectionEngine().evaluate(events)
        timeline = TimelineReconstructor().reconstruct(events, findings)

        chains = timeline.pivot_graph.chains()
        self.assertEqual(len(chains), 1)
        self.assertEqual(
            chains[0],
            [
                "arn:aws:iam::111111111111:user/dev",
                "arn:aws:iam::222222222222:role/SecurityJumpRole",
                "arn:aws:iam::333333333333:role/ProdBreakGlassAdmin",
            ],
        )
        self.assertEqual(timeline.pivot_graph.max_hop_depth(), 2)
        self.assertEqual(len(timeline.pivot_graph.cross_account_edges()), 2)

    def test_blast_radius_multi_account_metrics(self) -> None:
        events = self._three_account_chain_events()
        findings = DetectionEngine().evaluate(events)
        timeline = TimelineReconstructor().reconstruct(events, findings)

        self.assertEqual(
            timeline.blast_radius.accounts_affected,
            ["111111111111", "222222222222", "333333333333"],
        )
        self.assertEqual(
            timeline.blast_radius.regions_affected,
            ["eu-west-1", "us-east-1", "us-west-2"],
        )
        self.assertEqual(timeline.blast_radius.cross_account_pivots, 2)
        self.assertEqual(timeline.blast_radius.active_sessions, 3)
        self.assertGreaterEqual(timeline.blast_radius.risk_score, 80)
        self.assertIn("arn:aws:kms:eu-west-1:333333333333:key/abc-123", timeline.blast_radius.high_risk_resources)

    def test_kill_chain_stages_ordered(self) -> None:
        events = self._three_account_chain_events()
        findings = DetectionEngine().evaluate(events)
        timeline = TimelineReconstructor().reconstruct(events, findings)

        self.assertIn("Initial Access", timeline.stages_observed)
        self.assertIn("Lateral Movement", timeline.stages_observed)
        self.assertIn("Defense Evasion", timeline.stages_observed)
        self.assertIn("Impact", timeline.stages_observed)
        self.assertLess(
            timeline.stages_observed.index("Initial Access"),
            timeline.stages_observed.index("Impact"),
        )

    def test_get_federation_token_pivot(self) -> None:
        ev = make_event(
            event_source="sts.amazonaws.com",
            event_name="GetFederationToken",
            request_parameters={"name": "temp-ops"},
            response_elements={"credentials": {"accessKeyId": "ASIAFED1"}},
        )
        timeline = TimelineReconstructor().reconstruct([ev], [])
        self.assertEqual(len(timeline.pivot_graph.edges), 1)
        self.assertIn("federated-user/temp-ops", timeline.pivot_graph.edges[0].target_principal)

    def test_failed_assume_role_not_added_to_pivot_graph(self) -> None:
        ev = make_event(
            event_source="sts.amazonaws.com",
            event_name="AssumeRole",
            error_code="AccessDenied",
            request_parameters={"roleArn": "arn:aws:iam::222222222222:role/Denied"},
        )
        timeline = TimelineReconstructor().reconstruct([ev], [])
        self.assertEqual(len(timeline.pivot_graph.edges), 0)

    def test_clean_events_produce_zero_risk_score(self) -> None:
        evs = [make_event(event_name="DescribeInstances")]
        timeline = TimelineReconstructor().reconstruct(evs, [])
        self.assertEqual(timeline.blast_radius.risk_score, 0)
        self.assertEqual(timeline.total_findings, 0)

    def test_findings_only_filter_omits_benign_context(self) -> None:
        evs = [
            make_event(event_id="ok-1", event_name="DescribeInstances"),
            make_event(event_id="bad-1", event_source="cloudtrail.amazonaws.com", event_name="StopLogging"),
        ]
        findings = DetectionEngine().evaluate(evs)
        tl_all = TimelineReconstructor(include_context_events=True).reconstruct(evs, findings)
        tl_only = TimelineReconstructor(include_context_events=False).reconstruct(evs, findings)
        self.assertEqual(len(tl_all.entries), 2)
        self.assertEqual(len(tl_only.entries), 1)
        self.assertEqual(tl_only.entries[0].event_id, "bad-1")

    def test_timeline_json_and_markdown_outputs(self) -> None:
        events = self._three_account_chain_events()
        findings = DetectionEngine().evaluate(events)
        timeline = TimelineReconstructor().reconstruct(events, findings)

        parsed = json.loads(timeline.to_json())
        self.assertEqual(parsed["incident_id"], timeline.incident_id)
        self.assertIn("pivot_graph", parsed)
        self.assertIn("blast_radius", parsed)

        md = timeline.to_markdown()
        self.assertIn("# CloudTrail Incident Investigation Briefing", md)
        self.assertIn("## Identity Pivot Graph", md)
        self.assertIn("## Chronological Timeline", md)
        self.assertIn("StopLogging", md)


class TestCloudTrailSiemCLI(unittest.TestCase):
    """End-to-end tests for all 5 CLI subcommands, OASIS SARIF 2.1.0, and CI gate exit codes."""

    def _write_sample_log(self, directory: Path, records: list[dict]) -> Path:
        log_path = directory / "sample_trail.json"
        log_path.write_text(json.dumps({"Records": records}), encoding="utf-8")
        return log_path

    def test_cli_validate_rules_builtin_pass(self) -> None:
        code, out, err = run_cli_capture(["validate-rules"])
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertTrue(data["valid"])
        self.assertEqual(data["rule_count"], 24)

    def test_cli_validate_rules_invalid_custom_fails_with_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_rules.json"
            bad.write_text(json.dumps([{"rule_id": "X"}]), encoding="utf-8")
            code, out, _ = run_cli_capture(["validate-rules", "--rules", str(bad)])
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["valid"])

    def test_cli_scan_clean_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write_sample_log(Path(tmp), [make_raw_event(event_name="DescribeInstances")])
            code, out, _ = run_cli_capture(["scan", str(log), "--fail-on", "medium"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["finding_count"], 0)

    def test_cli_scan_critical_triggers_fail_on_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = self._write_sample_log(
                Path(tmp),
                [make_raw_event(event_source="cloudtrail.amazonaws.com", event_name="StopLogging")],
            )
            code, out, _ = run_cli_capture(["scan", str(log), "--fail-on", "high"])
            self.assertEqual(code, 2)
            payload = json.loads(out)
            self.assertEqual(payload["finding_count"], 1)
            self.assertEqual(payload["findings"][0]["rule_id"], "CT-LOG-001")

    def test_cli_scan_with_suppression_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = self._write_sample_log(
                root,
                [make_raw_event(event_source="iam.amazonaws.com", event_name="CreateAccessKey")],
            )
            sup = root / "sup.json"
            sup.write_text(
                json.dumps([{"suppression_id": "S1", "reason": "Expected rotation", "rule_ids": ["CT-IAM-003"]}]),
                encoding="utf-8",
            )
            code, out, _ = run_cli_capture(["scan", str(log), "--suppressions", str(sup), "--fail-on", "high"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["finding_count"], 0)

    def test_cli_timeline_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = self._write_sample_log(
                root,
                [
                    make_raw_event(
                        event_source="sts.amazonaws.com",
                        event_name="AssumeRole",
                        request_parameters={"roleArn": "arn:aws:iam::222222222222:role/Ops"},
                        response_elements={"credentials": {"accessKeyId": "ASIA99"}},
                    )
                ],
            )
            code_j, out_j, _ = run_cli_capture(["timeline", str(log), "--format", "json"])
            self.assertEqual(code_j, 0)
            self.assertEqual(json.loads(out_j)["blast_radius"]["cross_account_pivots"], 1)

            md_file = root / "report.md"
            code_m, _, _ = run_cli_capture(["timeline", str(log), "--format", "markdown", "-o", str(md_file)])
            self.assertEqual(code_m, 0)
            self.assertIn("# CloudTrail Incident Investigation Briefing", md_file.read_text(encoding="utf-8"))

    def test_cli_sarif_oasis_210_compliance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = self._write_sample_log(
                root,
                [
                    make_raw_event(event_source="kms.amazonaws.com", event_name="ScheduleKeyDeletion"),
                    make_raw_event(event_source="cloudtrail.amazonaws.com", event_name="DeleteTrail"),
                ],
            )
            sarif_path = root / "out.sarif"
            code, _, _ = run_cli_capture(["sarif", str(log), "-o", str(sarif_path), "--fail-on", "critical"])
            self.assertEqual(code, 2)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("sarif-2.1.0", sarif["$schema"])
            self.assertEqual(len(sarif["runs"]), 1)
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(driver["name"], "CloudTrail-SIEM-DaC")
            self.assertGreaterEqual(len(driver["rules"]), 24)
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), 2)
            for res in results:
                self.assertIn("ruleId", res)
                self.assertEqual(res["level"], "error")
                self.assertIn("text", res["message"])
                self.assertTrue(res["locations"])
                self.assertTrue(res["properties"]["mitreTactics"])
                self.assertTrue(res["properties"]["mitreTechniques"])

    def test_cli_verify_digest_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "t1.json.gz"
            with gzip.open(log_file, "wt", encoding="utf-8") as gz:
                gz.write(json.dumps({"Records": [make_raw_event()]}))
            d_file = root / "d1.json"
            d_file.write_text(
                json.dumps(
                    {
                        "digestStartTime": "2026-06-01T09:00:00Z",
                        "digestEndTime": "2026-06-01T10:00:00Z",
                        "logFiles": [{"s3Object": "t1.json.gz", "hashValue": sha256_file(log_file)}],
                    }
                ),
                encoding="utf-8",
            )
            code_ok, out_ok, _ = run_cli_capture(["verify-digest", str(d_file), "--log-dir", str(root)])
            self.assertEqual(code_ok, 0)
            self.assertTrue(json.loads(out_ok)["valid"])

            log_file.write_bytes(b"corrupted")
            code_bad, out_bad, _ = run_cli_capture(["verify-digest", str(d_file), "--log-dir", str(root)])
            self.assertEqual(code_bad, 2)
            self.assertFalse(json.loads(out_bad)["valid"])

    def test_cli_missing_input_returns_exit_1(self) -> None:
        code, _, err = run_cli_capture(["scan", "/nonexistent/file.json"])
        self.assertEqual(code, 1)
        self.assertIn("error", err)

    def test_exceeds_fail_threshold_matrix(self) -> None:
        ev = make_event(event_source="ec2.amazonaws.com", event_name="AssociateIamInstanceProfile")
        findings = DetectionEngine().evaluate([ev])  # medium
        self.assertFalse(exceeds_fail_threshold(findings, None))
        self.assertFalse(exceeds_fail_threshold(findings, "high"))
        self.assertTrue(exceeds_fail_threshold(findings, "medium"))
        self.assertTrue(exceeds_fail_threshold(findings, "low"))

    def test_build_sarif_report_skips_suppressed(self) -> None:
        sup = SuppressionRule(suppression_id="S-ALL", reason="Muted", rule_ids=["*"])
        eng = DetectionEngine(suppressions=[sup])
        ev = make_event(event_source="cloudtrail.amazonaws.com", event_name="StopLogging")
        findings = eng.evaluate([ev], include_suppressed=True)
        sarif = build_sarif_report(findings, eng.rules)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_cli_subprocess_e2e_no_pyc(self) -> None:
        cli_path = Path(__file__).resolve().parent / "cloudtrail_siem_cli.py"
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(cli_path), "validate-rules"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["valid"])


# Expand per-rule dedicated positive/negative matrix tests to ensure fine-grained coverage
class TestRuleCatalogGranularMatrix(unittest.TestCase):
    """Dedicated per-rule negative, metadata, and edge-case tests across all 24 built-in rules."""

    def setUp(self) -> None:
        self.rules_by_id = {r.rule_id: r for r in get_builtin_rules()}

    def _assert_rule_metadata(self, rule_id: str, expected_sev: str) -> None:
        self.assertIn(rule_id, self.rules_by_id)
        rule = self.rules_by_id[rule_id]
        self.assertEqual(rule.severity, expected_sev)
        self.assertTrue(1 <= len(rule.mitre_tactics) <= 3)
        self.assertTrue(1 <= len(rule.mitre_techniques) <= 3)
        self.assertGreater(rule.confidence, 0.0)
        self.assertLessEqual(rule.confidence, 1.0)

    def test_meta_ct_iam_001(self) -> None:
        self._assert_rule_metadata("CT-IAM-001", "critical")

    def test_meta_ct_iam_002(self) -> None:
        self._assert_rule_metadata("CT-IAM-002", "high")

    def test_meta_ct_log_001(self) -> None:
        self._assert_rule_metadata("CT-LOG-001", "critical")

    def test_meta_ct_log_002(self) -> None:
        self._assert_rule_metadata("CT-LOG-002", "high")

    def test_meta_ct_sec_001(self) -> None:
        self._assert_rule_metadata("CT-SEC-001", "critical")

    def test_meta_ct_sec_002(self) -> None:
        self._assert_rule_metadata("CT-SEC-002", "high")

    def test_meta_ct_iam_003(self) -> None:
        self._assert_rule_metadata("CT-IAM-003", "high")

    def test_meta_ct_iam_004(self) -> None:
        self._assert_rule_metadata("CT-IAM-004", "critical")

    def test_meta_ct_iam_005(self) -> None:
        self._assert_rule_metadata("CT-IAM-005", "high")

    def test_meta_ct_iam_006(self) -> None:
        self._assert_rule_metadata("CT-IAM-006", "high")

    def test_meta_ct_iam_007(self) -> None:
        self._assert_rule_metadata("CT-IAM-007", "high")

    def test_meta_ct_iam_008(self) -> None:
        self._assert_rule_metadata("CT-IAM-008", "medium")

    def test_meta_ct_sts_001(self) -> None:
        self._assert_rule_metadata("CT-STS-001", "medium")

    def test_meta_ct_kms_001(self) -> None:
        self._assert_rule_metadata("CT-KMS-001", "critical")

    def test_meta_ct_s3_001(self) -> None:
        self._assert_rule_metadata("CT-S3-001", "critical")

    def test_meta_ct_s3_002(self) -> None:
        self._assert_rule_metadata("CT-S3-002", "high")

    def test_meta_ct_ec2_001(self) -> None:
        self._assert_rule_metadata("CT-EC2-001", "high")

    def test_meta_ct_sec_003(self) -> None:
        self._assert_rule_metadata("CT-SEC-003", "high")

    def test_meta_ct_ssm_001(self) -> None:
        self._assert_rule_metadata("CT-SSM-001", "high")

    def test_meta_ct_ebs_001(self) -> None:
        self._assert_rule_metadata("CT-EBS-001", "critical")

    def test_meta_ct_idp_001(self) -> None:
        self._assert_rule_metadata("CT-IDP-001", "high")

    def test_meta_ct_auth_001(self) -> None:
        self._assert_rule_metadata("CT-AUTH-001", "high")

    def test_meta_ct_disc_001(self) -> None:
        self._assert_rule_metadata("CT-DISC-001", "medium")

    def test_meta_ct_net_001(self) -> None:
        self._assert_rule_metadata("CT-NET-001", "high")

    def test_edge_ct_log_001_delete_event_data_store(self) -> None:
        ev = make_event(event_source="cloudtrail.amazonaws.com", event_name="DeleteEventDataStore")
        self.assertIn("CT-LOG-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_log_002_put_event_selectors(self) -> None:
        ev = make_event(event_source="cloudtrail.amazonaws.com", event_name="PutEventSelectors")
        self.assertIn("CT-LOG-002", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_sec_001_delete_detector(self) -> None:
        ev = make_event(event_source="guardduty.amazonaws.com", event_name="DeleteDetector")
        self.assertIn("CT-SEC-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_sec_002_batch_disable_standards(self) -> None:
        ev = make_event(event_source="securityhub.amazonaws.com", event_name="BatchDisableStandards")
        self.assertIn("CT-SEC-002", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_iam_004_attach_role_policy_iam_full(self) -> None:
        ev = make_event(
            event_source="iam.amazonaws.com",
            event_name="AttachRolePolicy",
            request_parameters={"policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"},
        )
        self.assertIn("CT-IAM-004", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_iam_005_put_role_policy(self) -> None:
        ev = make_event(event_source="iam.amazonaws.com", event_name="PutRolePolicy")
        self.assertIn("CT-IAM-005", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_iam_008_replace_instance_profile(self) -> None:
        ev = make_event(event_source="ec2.amazonaws.com", event_name="ReplaceIamInstanceProfileAssociation")
        self.assertIn("CT-IAM-008", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_kms_001_disable_key(self) -> None:
        ev = make_event(event_source="kms.amazonaws.com", event_name="DisableKey")
        self.assertIn("CT-KMS-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_s3_002_delete_account_public_access_block(self) -> None:
        ev = make_event(event_source="s3.amazonaws.com", event_name="DeleteAccountPublicAccessBlock")
        self.assertIn("CT-S3-002", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_ec2_001_rdp_port_3389(self) -> None:
        ev = make_event(
            event_source="ec2.amazonaws.com",
            event_name="AuthorizeSecurityGroupIngress",
            request_parameters={"ipPermissions": [{"fromPort": 3389, "toPort": 3389, "cidrIp": "0.0.0.0/0"}]},
        )
        self.assertIn("CT-EC2-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_net_001_delete_nacl_entry(self) -> None:
        ev = make_event(event_source="ec2.amazonaws.com", event_name="DeleteNetworkAclEntry")
        self.assertIn("CT-NET-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_ct_idp_001_sso_inline_policy(self) -> None:
        ev = make_event(event_source="sso.amazonaws.com", event_name="PutInlinePolicyToPermissionSet")
        self.assertIn("CT-IDP-001", {f.rule_id for f in DetectionEngine().evaluate([ev])})

    def test_edge_disabled_rule_skipped(self) -> None:
        rule = get_builtin_rules()[0]
        rule.enabled = False
        eng = DetectionEngine(rules=[rule])
        ev = make_event(principal_type="Root", principal_arn="arn:aws:iam::111111111111:root")
        self.assertEqual(len(eng.evaluate([ev])), 0)

    def test_edge_normalized_event_to_dict_raw_toggle(self) -> None:
        ev = make_event()
        self.assertNotIn("raw_event", ev.to_dict(include_raw=False))
        self.assertIn("raw_event", ev.to_dict(include_raw=True))


if __name__ == "__main__":
    unittest.main()
