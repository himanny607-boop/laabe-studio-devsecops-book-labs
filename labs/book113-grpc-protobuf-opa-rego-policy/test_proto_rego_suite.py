#!/usr/bin/env python3
"""
test_proto_rego_suite.py — Comprehensive 70-test unittest suite for Book113.
Verifies Protobuf wire-level codec, .proto AST parser, PROTO-001..PROTO-020,
wire compatibility diffing, OPA Rego v1 static auditor (REGO-001..REGO-020),
cryptographic bundle verification, fail-closed evaluation, gRPC-to-Rego binding,
and unified SARIF 2.1.0 CI gate CLI exit codes (0/1/2).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_proto_rego_suite.py
"""
from __future__ import annotations

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from opa_rego_policy_auditor import (
    FailClosedPolicyEngine,
    OPARegoPolicyAuditor,
    compute_bundle_digest,
    export_rego_sarif,
    parse_rego_module,
    sign_bundle_manifest,
    verify_bundle_manifest,
)
from proto_rego_ci_gate import UnifiedProtoRegoGate, main as gate_main
from protobuf_wire_auditor import (
    WIRE_I32,
    WIRE_I64,
    WIRE_LEN,
    WIRE_VARINT,
    ProtobufWireAuditor,
    WireDecodeError,
    decode_packed_fixed32,
    decode_packed_fixed64,
    decode_packed_varints,
    decode_tag,
    decode_varint,
    decode_wire_stream,
    encode_field,
    encode_packed_varints,
    encode_tag,
    encode_varint,
    export_proto_sarif,
    parse_proto,
    zigzag_decode_32,
    zigzag_decode_64,
    zigzag_encode_32,
    zigzag_encode_64,
)

GOLDEN_PROTO = """
syntax = "proto3";
package acme.ledger.v1;

enum TransferStatus {
  TRANSFER_STATUS_UNSPECIFIED = 0;
  TRANSFER_STATUS_PENDING = 1;
  TRANSFER_STATUS_SETTLED = 2;
}

message CreateTransferRequest {
  string idempotency_key = 1;
  string account_id = 2;
  int64 amount_cents = 3;
  bytes payload_digest = 4; // max_bytes=64
  repeated string tags = 5; // max_items=16
  oneof routing_target {
    string iban = 6;
    string ach_routing = 7;
  }
  map<string, string> metadata = 8;
}

message CreateTransferResponse {
  string transfer_id = 1;
  TransferStatus status = 2;
}

message StreamEventsRequest {
  string cursor = 1;
  int32 max_batch_size = 2;
}

message StreamEventsResponse {
  string event_id = 1;
  string cursor = 2;
}

service LedgerService {
  option (sla.timeout_ms) = 2500;
  rpc CreateTransfer(CreateTransferRequest) returns (CreateTransferResponse);
  rpc StreamEvents(StreamEventsRequest) returns (stream StreamEventsResponse);
}
"""

GOLDEN_REGO = """
package acme.ledger.authz

import rego.v1

default allow := false

allowed_methods := {
  "/acme.ledger.v1.LedgerService/CreateTransfer": {"treasury_writer"},
  "/acme.ledger.v1.LedgerService/StreamEvents": {"treasury_reader", "treasury_writer"},
}

valid_input if {
  is_string(input.subject.id)
  is_array(input.subject.roles)
  is_string(input.grpc.method)
  is_string(input.tenant.id)
}

allow if {
  valid_input
  count(deny) == 0
  required_roles := allowed_methods[input.grpc.method]
  some role in input.subject.roles
  role in required_roles
  input.subject.tenant_id == input.tenant.id
}

deny contains msg if {
  not valid_input
  msg := "malformed_authorization_input"
}

deny contains msg if {
  valid_input
  input.subject.tenant_id != input.tenant.id
  msg := "cross_tenant_access_denied"
}

decision_log := {
  "allowed": allow,
  "deny": deny,
  "method": input.grpc.method,
  "subject": input.subject.id,
}
"""


class TestProtobufWireCodec(unittest.TestCase):
    """Tests 01-12: Byte-level Protobuf wire codec verification."""

    def test_01_varint_single_and_multibyte_roundtrip(self) -> None:
        for val in (0, 1, 127, 128, 300, 16384, (1 << 32) - 1, (1 << 63) - 1):
            raw = encode_varint(val)
            decoded, nxt = decode_varint(raw)
            self.assertEqual(decoded, val)
            self.assertEqual(nxt, len(raw))
        self.assertEqual(encode_varint(300), b"\xac\x02")

    def test_02_varint_negative_two_complement_10_bytes(self) -> None:
        raw = encode_varint(-1)
        self.assertEqual(len(raw), 10)
        decoded, nxt = decode_varint(raw)
        self.assertEqual(decoded, 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(nxt, 10)

    def test_03_varint_truncated_raises_error(self) -> None:
        with self.assertRaises(WireDecodeError):
            decode_varint(b"\x80\x80")

    def test_04_varint_overflow_exceeds_64_bits(self) -> None:
        bad = b"\xff" * 10 + b"\x01"
        with self.assertRaises(WireDecodeError):
            decode_varint(bad)

    def test_05_zigzag_32_roundtrip(self) -> None:
        pairs = [(0, 0), (-1, 1), (1, 2), (-2, 3), (2147483647, 4294967294), (-2147483648, 4294967295)]
        for plain, enc in pairs:
            self.assertEqual(zigzag_encode_32(plain), enc)
            self.assertEqual(zigzag_decode_32(enc), plain)

    def test_06_zigzag_64_roundtrip(self) -> None:
        for val in (0, -1, 1, -42, 42, -(1 << 62), (1 << 62) - 1):
            self.assertEqual(zigzag_decode_64(zigzag_encode_64(val)), val)

    def test_07_tag_encoding_and_reserved_rejection(self) -> None:
        tag = encode_tag(1, WIRE_VARINT)
        self.assertEqual(tag, b"\x08")
        fnum, wtype, nxt = decode_tag(tag)
        self.assertEqual((fnum, wtype, nxt), (1, WIRE_VARINT, 1))
        with self.assertRaises(ValueError):
            encode_tag(19500, WIRE_VARINT)

    def test_08_wire_stream_mixed_types_decode(self) -> None:
        payload = (
            encode_field(1, WIRE_VARINT, 150)
            + encode_field(2, WIRE_LEN, "hello-grpc")
            + encode_field(3, WIRE_I32, 0x12345678)
            + encode_field(4, WIRE_I64, 0x0102030405060708)
        )
        fields = decode_wire_stream(payload)
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[0].raw_value, 150)
        self.assertEqual(fields[1].raw_value, b"hello-grpc")
        self.assertEqual(fields[2].raw_value, 0x12345678)
        self.assertEqual(fields[3].raw_value, 0x0102030405060708)

    def test_09_packed_repeated_varints_roundtrip(self) -> None:
        raw = encode_packed_varints(4, [3, 270, 86942])
        fields = decode_wire_stream(raw)
        self.assertEqual(fields[0].wire_type, WIRE_LEN)
        self.assertEqual(decode_packed_varints(fields[0].raw_value), [3, 270, 86942])

    def test_10_packed_fixed32_and_fixed64_decode(self) -> None:
        p32 = struct.pack("<3I", 10, 20, 30)
        self.assertEqual(decode_packed_fixed32(p32), [10, 20, 30])
        p64 = struct.pack("<2d", 1.5, 2.25)
        self.assertEqual(decode_packed_fixed64(p64, as_double=True), [1.5, 2.25])
        with self.assertRaises(WireDecodeError):
            decode_packed_fixed32(b"\x01\x02\x03")

    def test_11_nested_message_and_map_entry_len_frame(self) -> None:
        entry = encode_field(1, WIRE_LEN, "env") + encode_field(2, WIRE_LEN, "prod")
        outer = encode_field(8, WIRE_LEN, entry)
        outer_fields = decode_wire_stream(outer)
        inner_fields = decode_wire_stream(outer_fields[0].raw_value)
        self.assertEqual(inner_fields[0].raw_value, b"env")
        self.assertEqual(inner_fields[1].raw_value, b"prod")

    def test_12_truncated_len_frame_raises_error(self) -> None:
        bad = encode_tag(2, WIRE_LEN) + encode_varint(20) + b"short"
        with self.assertRaises(WireDecodeError):
            decode_wire_stream(bad)


class TestProtobufSchemaAuditor(unittest.TestCase):
    """Tests 13-36: .proto AST parser and PROTO-001 through PROTO-020."""

    def setUp(self) -> None:
        self.auditor = ProtobufWireAuditor()

    def test_13_golden_schema_passes_with_perfect_score(self) -> None:
        rep = self.auditor.audit_schema(GOLDEN_PROTO, "ledger.proto")
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.exit_code, 0)
        self.assertTrue(rep.passed)

    def test_14_parser_handles_editions_nested_and_comments(self) -> None:
        src = """
        // Leading comment
        edition = "2023";
        /* block comment */
        package acme.core.v1;
        message Outer {
          message Inner {
            enum Code {
              CODE_UNSPECIFIED = 0;
              CODE_OK = 1;
            }
            Code code = 1;
          }
          reserved 99, 100 to 110;
          reserved "legacy_flag";
          Inner inner = 1;
        }
        """
        pf = parse_proto(src)
        self.assertEqual(pf.edition, "2023")
        self.assertEqual(pf.messages[0].nested_messages[0].nested_enums[0].name, "Code")
        self.assertEqual(pf.messages[0].reserved_ranges, [(99, 99), (100, 110)])
        self.assertIn("legacy_flag", pf.messages[0].reserved_names)

    def test_15_proto_001_reserved_impl_field_number(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { string x = 19001; }'
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-001", rep.rule_ids())
        self.assertEqual(rep.exit_code, 2)

    def test_16_proto_002_duplicate_field_number(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { string a = 1; int32 b = 1; }'
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-002", rep.rule_ids())

    def test_17_proto_003_collision_with_reserved_range_and_name(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { reserved 5 to 10; reserved "old_id"; string old_id = 7; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-003"), 2)

    def test_18_proto_004_missing_syntax_and_proto2_flagged(self) -> None:
        rep1 = self.auditor.audit_schema('package a.b.v1; message M { string a = 1; }')
        self.assertIn("PROTO-004", rep1.rule_ids())
        rep2 = self.auditor.audit_schema('syntax = "proto2"; package a.b.v1; message M { optional string a = 1; }')
        self.assertIn("PROTO-004", rep2.rule_ids())

    def test_19_proto_005_unversioned_package(self) -> None:
        src = 'syntax = "proto3"; package acme.payments; message M { string id = 1; }'
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-005", rep.rule_ids())

    def test_20_proto_006_enum_missing_zero_unspecified(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; enum Status { STATUS_ACTIVE = 1; }'
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-006", rep.rule_ids())

    def test_21_proto_007_enum_prefix_drift_and_alias(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; enum Mode { MODE_UNSPECIFIED = 0; FAST = 1; MODE_DUP = 1; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-007"), 2)

    def test_22_proto_008_illegal_map_key_types(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { map<double, string> bad1 = 1; map<bytes, int32> bad2 = 2; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-008"), 2)

    def test_23_proto_009_naming_drift(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message bad_msg { string camelField = 1; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-009"), 2)

    def test_24_proto_010_oneof_degenerate_and_repeated(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { oneof pick { repeated string vals = 1; } }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-010"), 2)

    def test_25_proto_011_unbounded_request_repeated_and_bytes(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message UploadRequest { repeated string items = 1; bytes blob = 2; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-011"), 2)

    def test_26_proto_012_deprecated_missing_sunset_and_hot_id_gt_15(self) -> None:
        src = 'syntax = "proto3"; package a.b.v1; message M { string old = 1 [deprecated = true]; string user_id = 20; }'
        rep = self.auditor.audit_schema(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-012"), 2)

    def test_27_proto_013_diff_wire_incompatible_type_change(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { int32 count = 1; int32 delta = 2; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { fixed32 count = 1; sint32 delta = 2; }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-013"), 2)

    def test_28_proto_013_diff_allows_wire_compatible_widening(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { int32 count = 1; string note = 2; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { int64 count = 1; bytes note = 2; }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertNotIn("PROTO-013", rep.rule_ids())
        self.assertTrue(rep.passed)

    def test_29_proto_014_diff_deleted_field_without_reserved(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { string id = 1; string legacy = 2; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { string id = 1; }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertIn("PROTO-014", rep.rule_ids())

    def test_30_proto_014_diff_deleted_field_with_tombstone_passes(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { string id = 1; string legacy = 2; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { reserved 2; reserved "legacy"; string id = 1; }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertNotIn("PROTO-014", rep.rule_ids())
        self.assertTrue(rep.passed)

    def test_31_proto_015_diff_reused_field_number_new_name(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { string email = 1; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { string phone = 1; }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertIn("PROTO-015", rep.rule_ids())

    def test_32_proto_016_diff_packable_and_oneof_transition(self) -> None:
        old = 'syntax = "proto3"; package a.b.v1; message M { int32 code = 1; string target = 2; }'
        new = 'syntax = "proto3"; package a.b.v1; message M { repeated int32 code = 1; oneof choice { string target = 2; string alt = 3; } }'
        rep = self.auditor.diff_schemas(old, new)
        self.assertEqual([f.rule_id for f in rep.findings].count("PROTO-016"), 2)

    def test_33_proto_017_missing_dedicated_rpc_wrappers(self) -> None:
        src = """
        syntax = "proto3"; package a.b.v1;
        message User { string id = 1; }
        service S {
          option (sla.timeout_ms) = 1000;
          rpc GetUser(User) returns (google.protobuf.Empty);
        }
        """
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-017", rep.rule_ids())

    def test_34_proto_018_mutating_rpc_missing_idempotency_key(self) -> None:
        src = """
        syntax = "proto3"; package a.b.v1;
        message ChargeCardRequest { string card_id = 1; int64 cents = 2; }
        message ChargeCardResponse { string tx_id = 1; }
        service Billing {
          option (sla.timeout_ms) = 1500;
          rpc ChargeCard(ChargeCardRequest) returns (ChargeCardResponse);
        }
        """
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-018", rep.rule_ids())

    def test_35_proto_019_missing_deadline_sla_contract(self) -> None:
        src = """
        syntax = "proto3"; package a.b.v1;
        message GetStatusRequest { string id = 1; }
        message GetStatusResponse { string state = 1; }
        service Health {
          rpc GetStatus(GetStatusRequest) returns (GetStatusResponse);
        }
        """
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-019", rep.rule_ids())
        self.assertEqual(rep.exit_code, 1)

    def test_36_proto_020_streaming_rpc_missing_backpressure_contract(self) -> None:
        src = """
        syntax = "proto3"; package a.b.v1;
        message WatchOrdersRequest { string account_id = 1; }
        message WatchOrdersResponse { string order_id = 1; }
        service Orders {
          option (sla.timeout_ms) = 30000;
          rpc WatchOrders(WatchOrdersRequest) returns (stream WatchOrdersResponse);
        }
        """
        rep = self.auditor.audit_schema(src)
        self.assertIn("PROTO-020", rep.rule_ids())


class TestOPARegoPolicyAuditor(unittest.TestCase):
    """Tests 37-58: Rego parser and REGO-001 through REGO-020."""

    def setUp(self) -> None:
        self.auditor = OPARegoPolicyAuditor(require_airgapped=True)

    def test_37_golden_rego_v1_policy_passes_perfectly(self) -> None:
        rep = self.auditor.audit_policy(GOLDEN_REGO, "ledger_authz.rego")
        self.assertEqual(rep.findings, [])
        self.assertTrue(rep.rego_v1_compliant)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.exit_code, 0)

    def test_38_comment_stripping_avoids_false_positives(self) -> None:
        policy = GOLDEN_REGO + "\n# default allow := true\n# http.send({\"url\": \"http://x\"})\n"
        rep = self.auditor.audit_policy(policy)
        self.assertEqual(rep.findings, [])

    def test_39_rego_001_fail_open_default_allow_true(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := true
        allow if { is_string(input.user.id) }
        deny contains "none" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-001", rep.rule_ids())
        self.assertEqual(rep.exit_code, 2)

    def test_40_rego_002_missing_explicit_default_allow(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        allow if { is_string(input.user.id) }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-002", rep.rule_ids())

    def test_41_rego_003_missing_rego_v1_and_future_keywords(self) -> None:
        src = """
        package acme.api.authz
        import future.keywords.if
        default allow := false
        allow if { true }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("REGO-003"), 2)
        self.assertFalse(rep.rego_v1_compliant)

    def test_42_rego_004_rule_body_missing_if_keyword(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow {
          input.action == "read"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-004", rep.rule_ids())
        self.assertFalse(rep.rego_v1_compliant)

    def test_43_rego_005_partial_set_missing_contains(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if { true }
        deny[msg] {
          msg := "bad"
        }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-005", rep.rule_ids())
        self.assertFalse(rep.rego_v1_compliant)

    def test_44_rego_006_legacy_equals_in_default_and_head(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow = false
        decision_log = {"allowed": allow}
        allow if { true }
        deny contains "x" if { false }
        """
        rep = self.auditor.audit_policy(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("REGO-006"), 2)

    def test_45_rego_007_wildcard_role_grant(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_array(input.subject.roles)
          "*" in input.subject.roles
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-007", rep.rule_ids())

    def test_46_rego_008_unverified_jwt_decode(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.auth.token)
          [_, payload, _] := io.jwt.decode(input.auth.token)
          payload.role == "admin"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-008", rep.rule_ids())

    def test_47_rego_008_verified_jwt_decode_passes(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.auth.token)
          [valid, _, payload] := io.jwt.decode_verify(input.auth.token, {"cert": data.jwks.cert})
          valid
          payload.role == "reader"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertNotIn("REGO-008", rep.rule_ids())

    def test_48_rego_009_http_send_blocked_in_airgapped_mode(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          resp := http.send({"method": "GET", "url": "https://idp.internal/check"})
          resp.status_code == 200
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-009", rep.rule_ids())

    def test_49_rego_010_redos_and_unanchored_regex(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.grpc.method)
          regex.match("(a+)+$", input.grpc.method)
          regex.match("/acme.v1.Admin", input.grpc.method)
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("REGO-010"), 2)

    def test_50_rego_011_implicit_iteration_variable_without_some(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_array(input.subject.roles)
          input.subject.roles[idx] == "ops"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-011", rep.rule_ids())

    def test_51_rego_012_cartesian_product_join(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_array(input.subject.roles)
          some r in input.subject.roles
          some p in data.permissions
          some res in data.resources
          r == p.role
          p.resource == res.id
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-012", rep.rule_ids())

    def test_52_rego_013_and_014_missing_deny_and_decision_log(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.subject.id)
          input.subject.id == "svc-1"
        }
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-013", rep.rule_ids())
        self.assertIn("REGO-014", rep.rule_ids())
        self.assertEqual(rep.exit_code, 1)

    def test_53_rego_015_hardcoded_secret_or_backdoor(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.subject.id)
          input.subject.id == "admin_backdoor"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-015", rep.rule_ids())

    def test_54_rego_016_missing_input_schema_guards(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          input.subject.tenant == input.resource.tenant
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-016", rep.rule_ids())

    def test_55_rego_017_unsafe_startswith_on_grpc_method(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          is_string(input.grpc.method)
          startswith(input.grpc.method, "/acme.public")
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-017", rep.rule_ids())

    def test_56_rego_018_flat_package_namespace(self) -> None:
        src = """
        package authz
        import rego.v1
        default allow := false
        allow if { true }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-018", rep.rule_ids())

    def test_57_rego_019_trace_debug_call_left_in_policy(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        allow if {
          trace("debugging authz")
          true
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertIn("REGO-019", rep.rule_ids())

    def test_58_rego_020_walk_input_and_recursive_function(self) -> None:
        src = """
        package acme.api.authz
        import rego.v1
        default allow := false
        recurse(x) := y if {
          y := recurse(x)
        }
        allow if {
          some [_, v] in walk(input)
          v == "ok"
        }
        deny contains "x" if { false }
        decision_log := {"allowed": allow}
        """
        rep = self.auditor.audit_policy(src)
        self.assertEqual([f.rule_id for f in rep.findings].count("REGO-020"), 2)


class TestFailClosedEngineAndUnifiedCIGate(unittest.TestCase):
    """Tests 59-70: Fail-Closed Evaluator, Signed Bundles, gRPC-to-Rego Binding & SARIF CLI."""

    def _build_engine(self, bundle_verified: bool = True) -> FailClosedPolicyEngine:
        eng = FailClosedPolicyEngine(bundle_digest="abc123", bundle_verified=bundle_verified)
        eng.load_data({
            "method_roles": {
                "/acme.ledger.v1.LedgerService/CreateTransfer": ["treasury_writer"],
                "/acme.ledger.v1.LedgerService/StreamEvents": ["treasury_reader", "treasury_writer"],
            }
        })
        eng.add_allow_rule(
            "rbac_method_match",
            lambda inp, data: any(
                r in data["method_roles"].get(inp["grpc"]["method"], [])
                for r in inp["subject"]["roles"]
            ),
        )
        eng.add_deny_rule(
            "tenant_isolation",
            lambda inp, _data: "cross_tenant" if inp["subject"]["tenant_id"] != inp["tenant"]["id"] else None,
        )
        return eng

    def test_59_fail_closed_engine_allows_valid_authorized_request(self) -> None:
        eng = self._build_engine()
        dec = eng.evaluate({
            "subject": {"id": "u-1", "roles": ["treasury_writer"], "tenant_id": "t-1"},
            "tenant": {"id": "t-1"},
            "grpc": {"method": "/acme.ledger.v1.LedgerService/CreateTransfer"},
        })
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.deny_reasons, [])
        self.assertIn("rbac_method_match", dec.matched_rules)
        log = dec.to_audit_log("u-1", "/acme.ledger.v1.LedgerService/CreateTransfer")
        self.assertEqual(log["bundle_digest"], "abc123")

    def test_60_fail_closed_engine_deny_overrides_allow(self) -> None:
        eng = self._build_engine()
        dec = eng.evaluate({
            "subject": {"id": "u-1", "roles": ["treasury_writer"], "tenant_id": "t-1"},
            "tenant": {"id": "t-2"},
            "grpc": {"method": "/acme.ledger.v1.LedgerService/CreateTransfer"},
        })
        self.assertFalse(dec.allowed)
        self.assertIn("tenant_isolation:cross_tenant", dec.deny_reasons)

    def test_61_fail_closed_engine_default_deny_on_unmatched_method(self) -> None:
        eng = self._build_engine()
        dec = eng.evaluate({
            "subject": {"id": "u-1", "roles": ["guest"], "tenant_id": "t-1"},
            "tenant": {"id": "t-1"},
            "grpc": {"method": "/acme.ledger.v1.LedgerService/CreateTransfer"},
        })
        self.assertFalse(dec.allowed)
        self.assertTrue(dec.fail_closed_triggered)

    def test_62_fail_closed_engine_unverified_bundle_blocks_all(self) -> None:
        eng = self._build_engine(bundle_verified=False)
        dec = eng.evaluate({
            "subject": {"id": "u-1", "roles": ["treasury_writer"], "tenant_id": "t-1"},
            "tenant": {"id": "t-1"},
            "grpc": {"method": "/acme.ledger.v1.LedgerService/CreateTransfer"},
        })
        self.assertFalse(dec.allowed)
        self.assertIn("bundle_integrity_failed", dec.deny_reasons)

    def test_63_fail_closed_engine_exception_fails_closed(self) -> None:
        eng = self._build_engine()
        dec = eng.evaluate({"subject": {}, "grpc": {}})
        self.assertFalse(dec.allowed)
        self.assertTrue(dec.fail_closed_triggered)
        self.assertTrue(any("eval_error:KeyError" in r for r in dec.deny_reasons))

    def test_64_fail_closed_engine_non_dict_input_fails_closed(self) -> None:
        eng = self._build_engine()
        dec = eng.evaluate(None)
        self.assertFalse(dec.allowed)
        self.assertIn("invalid_input_document", dec.deny_reasons)

    def test_65_bundle_digest_and_hmac_signature_tamper_detection(self) -> None:
        files = {"authz.rego": GOLDEN_REGO, "data.json": '{"env":"prod"}'}
        key = b"offline-k8s-signing-key-2026"
        digest = compute_bundle_digest(files)
        sig = sign_bundle_manifest(digest, key)
        self.assertTrue(verify_bundle_manifest(files, digest, sig, key))
        tampered = dict(files, **{"authz.rego": GOLDEN_REGO + "\ndefault allow := true\n"})
        self.assertFalse(verify_bundle_manifest(tampered, digest, sig, key))

    def test_66_unified_gate_passes_with_full_method_binding(self) -> None:
        gate = UnifiedProtoRegoGate()
        rep = gate.evaluate(
            service_name="ledger-svc",
            proto_files={"ledger.proto": GOLDEN_PROTO},
            rego_files={"authz.rego": GOLDEN_REGO},
            enforce_method_binding=True,
        )
        self.assertTrue(rep.passed)
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(rep.binding_findings, [])
        self.assertEqual(len(rep.bundle_digest), 64)

    def test_67_unified_gate_flags_unbound_grpc_method_bind_001(self) -> None:
        gate = UnifiedProtoRegoGate()
        rego_missing_stream = GOLDEN_REGO.replace("/acme.ledger.v1.LedgerService/StreamEvents", "/acme.ledger.v1.Other/Op")
        rep = gate.evaluate(
            service_name="ledger-svc",
            proto_files={"ledger.proto": GOLDEN_PROTO},
            rego_files={"authz.rego": rego_missing_stream},
            enforce_method_binding=True,
        )
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)
        self.assertEqual(rep.binding_findings[0].rule_id, "BIND-001")
        self.assertEqual(rep.binding_findings[0].grpc_method, "/acme.ledger.v1.LedgerService/StreamEvents")

    def test_68_sarif_2_1_0_schema_structure_for_all_engines(self) -> None:
        gate = UnifiedProtoRegoGate()
        bad_proto = 'package bad; message m { string x = 19005; }'
        bad_rego = 'package flat\ndefault allow = true\nallow { true }'
        rep = gate.evaluate(
            service_name="broken-svc",
            proto_files={"bad.proto": bad_proto},
            rego_files={"bad.rego": bad_rego},
        )
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(len(sarif["runs"]), 2)
        proto_sarif = export_proto_sarif(rep.proto_reports[0])
        rego_sarif = export_rego_sarif(rep.rego_reports[0])
        self.assertGreater(len(proto_sarif["runs"][0]["results"]), 0)
        self.assertGreater(len(rego_sarif["runs"][0]["results"]), 0)

    def test_69_cli_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p0 = Path(td) / "pass.json"
            p0.write_text(json.dumps({
                "service_name": "ok-svc",
                "proto_files": {"ledger.proto": GOLDEN_PROTO},
                "rego_files": {"authz.rego": GOLDEN_REGO},
                "enforce_method_binding": True,
            }), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc0 = gate_main(["proto_rego_ci_gate.py", str(p0)])
            self.assertEqual(rc0, 0)
            self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")

            # Exit code 1: MEDIUM only (missing deadline SLA option)
            med_proto = GOLDEN_PROTO.replace("  option (sla.timeout_ms) = 2500;\n", "")
            p1 = Path(td) / "warn.json"
            p1.write_text(json.dumps({
                "service_name": "warn-svc",
                "proto_files": {"ledger.proto": med_proto},
                "rego_files": {"authz.rego": GOLDEN_REGO},
            }), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc1 = gate_main(["proto_rego_ci_gate.py", str(p1)])
            self.assertEqual(rc1, 1)

            # Exit code 2: CRITICAL fail-open Rego
            p2 = Path(td) / "fail.json"
            p2.write_text(json.dumps({
                "service_name": "fail-svc",
                "rego_files": {"bad.rego": "package a.b\nimport rego.v1\ndefault allow := true\nallow if { true }"},
            }), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc2 = gate_main(["proto_rego_ci_gate.py", str(p2)])
            self.assertEqual(rc2, 2)

    def test_70_cli_missing_argument_returns_exit_code_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate_main(["proto_rego_ci_gate.py"])
        self.assertEqual(rc, 2)
        self.assertIn("Usage:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
