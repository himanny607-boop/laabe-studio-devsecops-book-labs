#!/usr/bin/env python3
"""Comprehensive 66-case verification suite for Terraform HCL2 & HTTP Security Headers Auditors.

Run without bytecode pollution:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

from datetime import date
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

# Ensure local code_samples directory is importable regardless of working directory
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import terraform_hcl_auditor as tf_aud
import http_security_headers_auditor as hdr_aud


# ===========================================================================
# Part I: HCL2 Lexer, Parser & Resolver Tests
# ===========================================================================


class TestHcl2LexerAndParser(unittest.TestCase):
    """Verify zero-dependency HCL2 lexing, AST construction, and variable resolution."""

    def test_01_comments_and_nested_blocks(self) -> None:
        hcl = """
        # Leading hash comment
        // Slash-slash comment
        /* Multi-line
           block comment */
        resource "aws_s3_bucket" "logs" {
          bucket = "corp-audit-logs"
          versioning {
            enabled = true
          }
        }
        """
        doc = tf_aud.parse_hcl_string(hcl, "main.tf")
        self.assertEqual(len(doc.blocks), 1)
        blk = doc.blocks[0]
        self.assertEqual(blk.address, "aws_s3_bucket.logs")
        self.assertEqual(blk.get_attr("bucket"), "corp-audit-logs")
        self.assertEqual(len(blk.child_blocks("versioning")), 1)
        self.assertTrue(blk.child_blocks("versioning")[0].get_attr("enabled"))

    def test_02_string_escapes_and_interpolation(self) -> None:
        hcl = r'''
        locals {
          greeting = "hello \"world\"\nline2"
          interpolated = "arn:aws:s3:::${var.bucket_name}/prefix-${"prod"}"
        }
        '''
        doc = tf_aud.parse_hcl_string(hcl)
        loc = doc.blocks[0]
        self.assertEqual(loc.get_attr("greeting"), 'hello "world"\nline2')
        self.assertIn("${var.bucket_name}", loc.get_attr("interpolated"))

    def test_03_heredoc_standard_and_indented(self) -> None:
        hcl = """
        locals {
          plain = <<EOF
line one
  line two
EOF
          indented = <<-POLICY
            {
              "Version": "2012-10-17"
            }
          POLICY
        }
        """
        doc = tf_aud.parse_hcl_string(hcl)
        loc = doc.blocks[0]
        self.assertEqual(loc.get_attr("plain"), "line one\n  line two")
        parsed_json = json.loads(loc.get_attr("indented"))
        self.assertEqual(parsed_json["Version"], "2012-10-17")

    def test_04_lists_maps_numbers_and_negative_literals(self) -> None:
        hcl = """
        resource "aws_security_group" "demo" {
          ingress {
            from_port   = 0
            to_port     = 65535
            protocol    = -1
            cidr_blocks = ["10.0.0.0/8", "192.168.0.0/16"]
          }
          tags = {
            Environment = "prod"
            Tier        = 3
            Ratio       = 0.75
            Active      = true
            Optional    = null
          }
        }
        """
        doc = tf_aud.parse_hcl_string(hcl)
        sg = doc.blocks[0]
        ing = sg.child_blocks("ingress")[0]
        self.assertEqual(ing.get_attr("protocol"), -1)
        self.assertEqual(ing.get_attr("cidr_blocks"), ["10.0.0.0/8", "192.168.0.0/16"])
        tags = sg.get_attr("tags")
        self.assertEqual(tags["Tier"], 3)
        self.assertAlmostEqual(tags["Ratio"], 0.75)
        self.assertIs(tags["Active"], True)
        self.assertIsNone(tags["Optional"])

    def test_05_jsonencode_ast_evaluation(self) -> None:
        hcl = """
        resource "aws_iam_policy" "reader" {
          name = "s3-reader"
          policy = jsonencode({
            Version = "2012-10-17"
            Statement = [
              {
                Effect   = "Allow"
                Action   = ["s3:GetObject"]
                Resource = "arn:aws:s3:::example-bucket/*"
              }
            ]
          })
        }
        """
        doc = tf_aud.parse_hcl_string(hcl)
        pol = doc.blocks[0].get_attr("policy")
        self.assertIsInstance(pol, dict)
        self.assertEqual(pol["Statement"][0]["Effect"], "Allow")

    def test_06_cross_file_variable_and_local_resolution(self) -> None:
        vars_doc = tf_aud.parse_hcl_string(
            'variable "db_public" { default = true }\nlocals { open_cidr = ["0.0.0.0/0"] }\n',
            "variables.tf",
        )
        main_doc = tf_aud.parse_hcl_string(
            """
            resource "aws_db_instance" "app" {
              storage_encrypted   = true
              publicly_accessible = var.db_public
            }
            resource "aws_security_group" "ssh" {
              ingress {
                from_port   = 22
                to_port     = 22
                protocol    = "tcp"
                cidr_blocks = local.open_cidr
              }
            }
            """,
            "main.tf",
        )
        auditor = tf_aud.TerraformSecurityAuditor()
        report = auditor.audit_documents([vars_doc, main_doc])
        ids = {f.rule_id for f in report.findings}
        self.assertIn("TFSEC-008", ids)
        self.assertIn("TFSEC-005", ids)

    def test_07_unterminated_string_raises_syntax_error(self) -> None:
        with self.assertRaises(tf_aud.HclSyntaxError):
            tf_aud.parse_hcl_string('resource "aws_s3_bucket" "bad" { bucket = "unterminated\n }')

    def test_08_unterminated_heredoc_raises_syntax_error(self) -> None:
        with self.assertRaises(tf_aud.HclSyntaxError):
            tf_aud.parse_hcl_string('locals { x = <<EOF\nhello world\n')

    def test_09_unterminated_block_comment_raises_syntax_error(self) -> None:
        with self.assertRaises(tf_aud.HclSyntaxError):
            tf_aud.parse_hcl_string('/* unclosed comment\nresource "a" "b" {}')


# ===========================================================================
# Part II: 22 Terraform IaC Security Rules & Governance Tests
# ===========================================================================


class TestTerraformSecurityRules(unittest.TestCase):
    """Verify every production rule TFSEC-001..TFSEC-022 plus suppressions and SARIF."""

    def _audit(self, hcl: str, **kwargs) -> tf_aud.AuditReport:
        return tf_aud.TerraformSecurityAuditor(**kwargs).audit_hcl_text(hcl)

    def test_10_tfsec_001_s3_public_acl(self) -> None:
        rep = self._audit('resource "aws_s3_bucket_acl" "pub" { bucket = "b" acl = "public-read" }')
        self.assertIn("TFSEC-001", {f.rule_id for f in rep.findings})

    def test_11_tfsec_002_003_004_bare_s3_bucket(self) -> None:
        rep = self._audit('resource "aws_s3_bucket" "bare" { bucket = "bare-bucket" }')
        ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"TFSEC-002", "TFSEC-003", "TFSEC-004"}.issubset(ids))

    def test_12_s3_bucket_fully_hardened_passes_clean(self) -> None:
        hcl = """
        resource "aws_s3_bucket" "secure" {
          bucket = "secure-data"
        }
        resource "aws_s3_bucket_public_access_block" "secure" {
          bucket                  = aws_s3_bucket.secure.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        resource "aws_s3_bucket_server_side_encryption_configuration" "secure" {
          bucket = aws_s3_bucket.secure.id
        }
        resource "aws_s3_bucket_versioning" "secure" {
          bucket = aws_s3_bucket.secure.id
          versioning_configuration {
            status = "Enabled"
          }
        }
        """
        rep = self._audit(hcl)
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")

    def test_13_tfsec_002_incomplete_public_access_block(self) -> None:
        hcl = """
        resource "aws_s3_bucket_public_access_block" "weak" {
          bucket                  = "my-bucket"
          block_public_acls       = true
          block_public_policy     = false
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-002", {f.rule_id for f in rep.findings})

    def test_14_tfsec_005_sg_open_ssh_and_rdp(self) -> None:
        hcl = """
        resource "aws_security_group" "admin" {
          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
          ingress {
            from_port        = 3389
            to_port          = 3389
            protocol         = "tcp"
            ipv6_cidr_blocks = ["::/0"]
          }
        }
        """
        rep = self._audit(hcl)
        tf5 = [f for f in rep.findings if f.rule_id == "TFSEC-005"]
        self.assertEqual(len(tf5), 2)

    def test_15_tfsec_006_sg_all_ports_ingress(self) -> None:
        hcl = """
        resource "aws_security_group_rule" "wide" {
          type        = "ingress"
          from_port   = 0
          to_port     = 0
          protocol    = "-1"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-006", {f.rule_id for f in rep.findings})

    def test_16_tfsec_007_008_rds_unencrypted_and_public(self) -> None:
        hcl = """
        resource "aws_db_instance" "prod" {
          engine              = "postgres"
          storage_encrypted   = false
          publicly_accessible = true
        }
        """
        rep = self._audit(hcl)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("TFSEC-007", ids)
        self.assertIn("TFSEC-008", ids)

    def test_17_tfsec_009_ebs_and_ec2_unencrypted(self) -> None:
        hcl = """
        resource "aws_ebs_volume" "vol" {
          availability_zone = "us-east-1a"
          size              = 50
        }
        resource "aws_instance" "web" {
          ami = "ami-0123456789abcdef0"
          root_block_device {
            volume_size = 30
            encrypted   = false
          }
          metadata_options {
            http_tokens = "required"
          }
        }
        """
        rep = self._audit(hcl)
        tf9 = [f for f in rep.findings if f.rule_id == "TFSEC-009"]
        self.assertEqual(len(tf9), 2)

    def test_18_tfsec_010_iam_wildcard_json_and_policy_doc(self) -> None:
        hcl = """
        resource "aws_iam_policy" "god_mode" {
          name = "admin-all"
          policy = jsonencode({
            Version = "2012-10-17"
            Statement = [{
              Effect   = "Allow"
              Action   = "*"
              Resource = "*"
            }]
          })
        }
        data "aws_iam_policy_document" "also_wild" {
          statement {
            effect    = "Allow"
            actions   = ["*:*"]
            resources = ["*"]
          }
        }
        """
        rep = self._audit(hcl)
        tf10 = [f for f in rep.findings if f.rule_id == "TFSEC-010"]
        self.assertEqual(len(tf10), 2)

    def test_19_tfsec_011_hardcoded_secrets_and_keys(self) -> None:
        sample_aws_id = "AKIA" + "IOSFODNN7EXAMPLE"
        hcl = f"""
        resource "aws_db_instance" "db" {{
          storage_encrypted   = true
          publicly_accessible = false
          master_password     = "SuperSecretProdPass99!"
        }}
        locals {{
          leaked_key = "{sample_aws_id}"
        }}
        """
        rep = self._audit(hcl)
        tf11 = [f for f in rep.findings if f.rule_id == "TFSEC-011"]
        self.assertEqual(len(tf11), 2)

    def test_20_tfsec_011_secret_var_reference_is_not_flagged(self) -> None:
        hcl = """
        resource "aws_db_instance" "db" {
          storage_encrypted   = true
          publicly_accessible = false
          master_password     = var.db_password
        }
        """
        rep = self._audit(hcl)
        self.assertNotIn("TFSEC-011", {f.rule_id for f in rep.findings})

    def test_21_tfsec_012_cloudtrail_integrity(self) -> None:
        hcl = """
        resource "aws_cloudtrail" "audit" {
          name                       = "org-trail"
          enable_log_file_validation = false
          is_multi_region_trail      = false
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-012", {f.rule_id for f in rep.findings})

    def test_22_tfsec_013_kms_key_rotation(self) -> None:
        hcl = """
        resource "aws_kms_key" "data" {
          description         = "App data key"
          enable_key_rotation = false
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-013", {f.rule_id for f in rep.findings})

    def test_23_tfsec_014_ec2_imdsv1_not_disabled(self) -> None:
        hcl = """
        resource "aws_instance" "legacy" {
          ami = "ami-0123456789abcdef0"
          metadata_options {
            http_tokens = "optional"
          }
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-014", {f.rule_id for f in rep.findings})

    def test_24_tfsec_015_016_017_terraform_supply_chain_and_backend(self) -> None:
        hcl = """
        terraform {
          required_providers {
            aws = {
              source = "hashicorp/aws"
            }
          }
          backend "s3" {
            bucket = "corp-tf-state"
            key    = "prod/terraform.tfstate"
          }
        }
        """
        rep = self._audit(hcl)
        ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"TFSEC-015", "TFSEC-016", "TFSEC-017"}.issubset(ids))

    def test_25_tfsec_017_http_backend_plaintext(self) -> None:
        hcl = """
        terraform {
          required_version = "~> 1.9.0"
          backend "http" {
            address = "http://state.internal/prod"
          }
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-017", {f.rule_id for f in rep.findings})

    def test_26_tfsec_018_azure_storage_https_and_tls(self) -> None:
        hcl = """
        resource "azurerm_storage_account" "sa" {
          name                       = "corpstore"
          https_traffic_only_enabled = false
          min_tls_version            = "TLS1_0"
        }
        """
        rep = self._audit(hcl)
        tf18 = [f for f in rep.findings if f.rule_id == "TFSEC-018"]
        self.assertEqual(len(tf18), 2)

    def test_27_tfsec_019_gcp_firewall_open_ssh_and_all(self) -> None:
        hcl = """
        resource "google_compute_firewall" "bad_ssh" {
          name          = "allow-ssh"
          source_ranges = ["0.0.0.0/0"]
          allow {
            protocol = "tcp"
            ports    = ["22"]
          }
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-019", {f.rule_id for f in rep.findings})

    def test_28_tfsec_020_module_unpinned_and_http(self) -> None:
        hcl = """
        module "vpc_registry" {
          source = "terraform-aws-modules/vpc/aws"
        }
        module "git_unpinned" {
          source = "git::https://github.com/org/infra-mod.git"
        }
        module "insecure_http" {
          source = "http://artifacts.internal/mod.zip"
        }
        module "local_ok" {
          source = "./modules/network"
        }
        """
        rep = self._audit(hcl)
        tf20 = [f for f in rep.findings if f.rule_id == "TFSEC-020"]
        self.assertEqual(len(tf20), 3)

    def test_29_tfsec_021_s3_bucket_policy_wildcard_principal(self) -> None:
        hcl = """
        resource "aws_s3_bucket_policy" "public_read" {
          bucket = "docs-bucket"
          policy = jsonencode({
            Version = "2012-10-17"
            Statement = [{
              Effect    = "Allow"
              Principal = "*"
              Action    = "s3:GetObject"
              Resource  = "arn:aws:s3:::docs-bucket/*"
            }]
          })
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-021", {f.rule_id for f in rep.findings})

    def test_30_tfsec_022_sg_unrestricted_egress(self) -> None:
        hcl = """
        resource "aws_security_group" "app" {
          egress {
            from_port   = 0
            to_port     = 0
            protocol    = "-1"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
        rep = self._audit(hcl)
        self.assertIn("TFSEC-022", {f.rule_id for f in rep.findings})
        # LOW finding should still pass default HIGH fail_on gate
        self.assertTrue(rep.passed)

    def test_31_inline_suppression_with_reason(self) -> None:
        hcl = """
        # tfguard:ignore TFSEC-008 reason="Controlled bastion test DB" expires=2028-12-31
        resource "aws_db_instance" "sandbox" {
          storage_encrypted   = true
          publicly_accessible = true
        }
        """
        rep = self._audit(hcl, strict_suppressions=True, reference_date=date(2026, 6, 1))
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(len(rep.suppressed_findings), 1)
        self.assertEqual(rep.suppressed_findings[0].suppression_reason, "Controlled bastion test DB")
        self.assertTrue(rep.passed)

    def test_32_expired_suppression_reactivates_finding(self) -> None:
        hcl = """
        # tfguard:ignore TFSEC-008 reason="Temporary migration" expires=2025-01-01
        resource "aws_db_instance" "legacy" {
          storage_encrypted   = true
          publicly_accessible = true
        }
        """
        rep = self._audit(hcl, reference_date=date(2026, 6, 1))
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].rule_id, "TFSEC-008")
        self.assertFalse(rep.passed)

    def test_33_strict_suppression_rejects_missing_reason(self) -> None:
        hcl = """
        # tfguard:ignore TFSEC-013
        resource "aws_kms_key" "k" {
          enable_key_rotation = false
        }
        """
        rep_relaxed = self._audit(hcl, strict_suppressions=False)
        rep_strict = self._audit(hcl, strict_suppressions=True)
        self.assertEqual(len(rep_relaxed.findings), 0)
        self.assertEqual(len(rep_strict.findings), 1)

    def test_34_terraform_sarif_2_1_0_schema_validity(self) -> None:
        hcl = """
        # tfguard:ignore TFSEC-013 reason="Legacy HSM key"
        resource "aws_kms_key" "k" { enable_key_rotation = false }
        resource "aws_ebs_volume" "v" { encrypted = false }
        """
        rep = self._audit(hcl)
        sarif = json.loads(tf_aud.format_sarif_report(rep))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], tf_aud.SARIF_SCHEMA)
        run = sarif["runs"][0]
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 22)
        self.assertEqual(len(run["results"]), 2)
        sup_results = [r for r in run["results"] if "suppressions" in r]
        self.assertEqual(len(sup_results), 1)
        self.assertEqual(sup_results[0]["ruleId"], "TFSEC-013")

    def test_35_terraform_markdown_and_json_reports(self) -> None:
        rep = self._audit('resource "aws_ebs_volume" "v" { encrypted = false }')
        md = tf_aud.format_markdown_report(rep)
        js = json.loads(tf_aud.format_json_report(rep))
        self.assertIn("TFSEC-009", md)
        self.assertIn("FAIL", md)
        self.assertEqual(js["active_findings_count"], 1)

    def test_36_terraform_cli_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_tf = Path(tmp) / "clean.tf"
            clean_tf.write_text(
                'terraform { required_version = "~> 1.9.0" }\n'
                'resource "aws_kms_key" "ok" { enable_key_rotation = true }\n',
                encoding="utf-8",
            )
            bad_tf = Path(tmp) / "bad.tf"
            bad_tf.write_text('resource "aws_ebs_volume" "v" { encrypted = false }\n', encoding="utf-8")
            broken_tf = Path(tmp) / "broken.tf"
            broken_tf.write_text('resource "aws_ebs_volume" "x" { encrypted = "unclosed\n', encoding="utf-8")

            with patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(tf_aud.main([str(clean_tf), "--format", "json"]), 0)
                self.assertEqual(tf_aud.main([str(bad_tf), "--fail-on", "HIGH"]), 1)
            with patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(tf_aud.main([str(broken_tf)]), 2)
                self.assertEqual(tf_aud.main([str(Path(tmp) / "missing.tf")]), 2)


# ===========================================================================
# Part III: HTTP Security Headers & CSP Level 3 Tests
# ===========================================================================


class TestHttpHeaderIngestionAndHygiene(unittest.TestCase):
    """Verify raw HTTP, JSON, tuple ingestion, body cutoff, and duplicate detection."""

    def test_37_parse_raw_http_with_status_and_body(self) -> None:
        raw = (
            "HTTP/2 200\r\n"
            "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "\r\n"
            "<html>body: not a header</html>"
        )
        headers, lines = hdr_aud.parse_raw_http_headers(raw)
        self.assertEqual(headers["x-content-type-options"], ["nosniff"])
        self.assertNotIn("<html>body", headers)
        self.assertEqual(lines["strict-transport-security"], 2)

    def test_38_parse_json_header_map(self) -> None:
        payload = json.dumps({
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Set-Cookie": ["a=1; Secure; HttpOnly; SameSite=Lax", "b=2; Secure; HttpOnly; SameSite=Strict"],
        })
        headers, _ = hdr_aud.normalize_headers_input(payload)
        self.assertEqual(len(headers["set-cookie"]), 2)

    def test_39_parse_tuple_list(self) -> None:
        headers, _ = hdr_aud.normalize_headers_input([("X-Content-Type-Options", "nosniff")])
        self.assertEqual(headers["x-content-type-options"], ["nosniff"])

    def test_40_malformed_raw_header_raises_parse_error(self) -> None:
        with self.assertRaises(hdr_aud.HeaderParseError):
            hdr_aud.parse_raw_http_headers("NotAValidHeaderLineWithoutColon\n")

    def test_41_malformed_json_raises_parse_error(self) -> None:
        with self.assertRaises(hdr_aud.HeaderParseError):
            hdr_aud.normalize_headers_input("{invalid json")

    def test_42_hdr_029_duplicate_single_value_header(self) -> None:
        raw = (
            "X-Content-Type-Options: nosniff\n"
            "X-Content-Type-Options: nosniff\n"
        )
        rep = hdr_aud.HttpSecurityHeadersAuditor().audit(raw)
        self.assertIn("HDR-029", {f.rule_id for f in rep.findings})


class TestCspLevel3DeepAnalysis(unittest.TestCase):
    """Verify CSP Level 3 directive AST, fallback resolution, nonces, hashes, and strict-dynamic."""

    def _audit_csp(self, csp: str, profile: str = "strict-spa") -> hdr_aud.HeaderAuditReport:
        base = hdr_aud.generate_baseline_headers(profile)
        base["Content-Security-Policy"] = csp
        return hdr_aud.HttpSecurityHeadersAuditor(profile=profile).audit(base)

    def test_43_hdr_001_missing_csp(self) -> None:
        base = hdr_aud.generate_baseline_headers("strict-spa")
        del base["Content-Security-Policy"]
        rep = hdr_aud.HttpSecurityHeadersAuditor().audit(base)
        self.assertIn("HDR-001", {f.rule_id for f in rep.findings})

    def test_44_hdr_002_duplicate_csp_directive(self) -> None:
        csp = "default-src 'none'; script-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
        rep = self._audit_csp(csp)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("HDR-002", ids)
        # Second duplicate script-src is ignored by browsers per W3C CSP3, so HDR-003 should NOT fire
        self.assertNotIn("HDR-003", ids)

    def test_45_hdr_003_unsafe_inline_without_nonce(self) -> None:
        csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep = self._audit_csp(csp)
        self.assertIn("HDR-003", {f.rule_id for f in rep.findings})

    def test_46_hdr_003_unsafe_inline_ignored_when_nonce_present(self) -> None:
        csp = (
            "default-src 'none'; "
            "script-src 'nonce-AbCdEf0123456789GhIjKlMn' 'strict-dynamic' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'; upgrade-insecure-requests"
        )
        rep = self._audit_csp(csp)
        self.assertNotIn("HDR-003", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.grade, "A+")

    def test_47_hdr_004_unsafe_eval_flagged(self) -> None:
        csp = "default-src 'none'; script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep = self._audit_csp(csp)
        self.assertIn("HDR-004", {f.rule_id for f in rep.findings})

    def test_48_hdr_005_wildcard_and_data_script_source(self) -> None:
        csp = "default-src 'none'; script-src * data: http:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep = self._audit_csp(csp)
        self.assertIn("HDR-005", {f.rule_id for f in rep.findings})

    def test_49_hdr_006_007_008_missing_object_base_frame(self) -> None:
        csp = "script-src 'self'"
        rep = self._audit_csp(csp)
        ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"HDR-006", "HDR-007", "HDR-008"}.issubset(ids))

    def test_50_hdr_009_strict_dynamic_without_nonce_or_hash(self) -> None:
        csp = "default-src 'none'; script-src 'strict-dynamic' 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep = self._audit_csp(csp)
        self.assertIn("HDR-009", {f.rule_id for f in rep.findings})

    def test_51_hdr_010_weak_nonce_and_truncated_hash(self) -> None:
        csp = "default-src 'none'; script-src 'nonce-short123' 'sha256-abc'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep = self._audit_csp(csp)
        hdr10 = [f for f in rep.findings if f.rule_id == "HDR-010"]
        self.assertEqual(len(hdr10), 2)

    def test_52_hdr_011_html_missing_form_action_and_upgrade(self) -> None:
        csp = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        rep_spa = self._audit_csp(csp, profile="strict-spa")
        rep_api = self._audit_csp(csp, profile="api")
        self.assertIn("HDR-011", {f.rule_id for f in rep_spa.findings})
        self.assertNotIn("HDR-011", {f.rule_id for f in rep_api.findings})


class TestHstsIsolationCorsCookiesAndBaselines(unittest.TestCase):
    """Verify HSTS, COOP/COEP/CORP, CORS, Set-Cookie prefixes, baselines, SARIF, and CLI."""

    def test_53_hsts_missing_short_and_preload_eligibility(self) -> None:
        p_ok = hdr_aud.parse_hsts_header("max-age=63072000; includeSubDomains; preload")
        self.assertTrue(p_ok.preload_eligible)

        p_short = hdr_aud.parse_hsts_header("max-age=86400")
        self.assertFalse(p_short.preload_eligible)

        base = hdr_aud.generate_baseline_headers("api")
        base["Strict-Transport-Security"] = "max-age=3600"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("HDR-013", ids)
        self.assertIn("HDR-014", ids)

        del base["Strict-Transport-Security"]
        rep_miss = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        self.assertIn("HDR-012", {f.rule_id for f in rep_miss.findings})

    def test_54_browser_hardening_xcto_referrer_permissions_isolation(self) -> None:
        rep = hdr_aud.HttpSecurityHeadersAuditor().audit({"Content-Type": "text/html"})
        ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"HDR-015", "HDR-016", "HDR-017", "HDR-018"}.issubset(ids))
        self.assertFalse(rep.cross_origin_isolated)

    def test_55_unsafe_referrer_policy_flagged(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Referrer-Policy"] = "unsafe-url"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        self.assertIn("HDR-016", {f.rule_id for f in rep.findings})

    def test_56_deprecated_xss_protection_and_server_disclosure(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["X-XSS-Protection"] = "1; mode=block"
        base["X-Powered-By"] = "Express"
        base["Server"] = "nginx/1.24.0"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("HDR-019", ids)
        hdr20 = [f for f in rep.findings if f.rule_id == "HDR-020"]
        self.assertEqual(len(hdr20), 2)

    def test_57_cors_wildcard_with_credentials_is_critical(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Access-Control-Allow-Origin"] = "*"
        base["Access-Control-Allow-Credentials"] = "true"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        self.assertIn("HDR-021", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.grade, "F")
        self.assertFalse(rep.passed)

    def test_58_cors_null_origin_and_missing_vary(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Access-Control-Allow-Origin"] = "null"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("HDR-022", ids)
        self.assertIn("HDR-024", ids)

    def test_59_cors_untrusted_origin_reflection_probe(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Access-Control-Allow-Origin"] = "https://untrusted.example"
        base["Access-Control-Allow-Credentials"] = "true"
        base["Vary"] = "Origin"
        aud = hdr_aud.HttpSecurityHeadersAuditor(
            profile="api",
            request_origin="https://untrusted.example",
        )
        rep = aud.audit(base)
        self.assertIn("HDR-023", {f.rule_id for f in rep.findings})
        self.assertNotIn("HDR-024", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.grade, "F")

    def test_60_cookie_missing_secure_httponly_samesite(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Set-Cookie"] = "session_id=abc123; Path=/"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"HDR-025", "HDR-026", "HDR-027"}.issubset(ids))

    def test_61_cookie_samesite_none_requires_secure(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Set-Cookie"] = "prefs=dark; HttpOnly; SameSite=None"
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        hdr27 = [f for f in rep.findings if f.rule_id == "HDR-027"]
        self.assertEqual(len(hdr27), 1)
        self.assertEqual(hdr27[0].severity, hdr_aud.Severity.HIGH)

    def test_62_cookie_host_and_secure_prefix_contracts(self) -> None:
        base = hdr_aud.generate_baseline_headers("api")
        base["Set-Cookie"] = [
            "__Host-sid=xyz; Secure; HttpOnly; SameSite=Strict; Path=/app; Domain=example.com",
            "__Secure-tok=123; HttpOnly; SameSite=Lax; Path=/",
            "__Host-good=ok; Secure; HttpOnly; SameSite=Strict; Path=/",
        ]
        rep = hdr_aud.HttpSecurityHeadersAuditor(profile="api").audit(base)
        hdr28 = [f for f in rep.findings if f.rule_id == "HDR-028"]
        self.assertEqual(len(hdr28), 2)
        self.assertEqual(rep.cookies_inspected, 3)

    def test_63_all_three_generated_baselines_score_grade_a_plus(self) -> None:
        for profile in ("strict-spa", "api", "static-docs"):
            headers = hdr_aud.generate_baseline_headers(profile)
            rep = hdr_aud.HttpSecurityHeadersAuditor(profile=profile, min_score=95).audit(headers)
            self.assertEqual(rep.score, 100, f"Profile {profile} failed with findings: {rep.findings}")
            self.assertEqual(rep.grade, "A+")
            self.assertTrue(rep.cross_origin_isolated)
            self.assertTrue(rep.hsts_summary["preload_eligible"])
            self.assertTrue(rep.passed)

    def test_64_headers_sarif_2_1_0_schema_and_markdown(self) -> None:
        rep = hdr_aud.HttpSecurityHeadersAuditor().audit({"Server": "nginx/1.25.1"})
        sarif = json.loads(hdr_aud.format_sarif_report(rep))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], hdr_aud.SARIF_SCHEMA)
        self.assertGreaterEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 29)
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        md = hdr_aud.format_markdown_report(rep)
        self.assertIn("# HTTP & CSP Security Headers Audit", md)

    def test_65_headers_cli_exit_codes_and_baseline_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_file = Path(tmp) / "good.json"
            good_file.write_text(json.dumps(hdr_aud.generate_baseline_headers("strict-spa")), encoding="utf-8")
            bad_file = Path(tmp) / "bad.txt"
            bad_file.write_text("HTTP/1.1 200 OK\nServer: Apache/2.4.58\n", encoding="utf-8")
            broken_file = Path(tmp) / "broken.txt"
            broken_file.write_text("INVALID LINE WITHOUT COLON\n", encoding="utf-8")

            out_buf = io.StringIO()
            with patch("sys.stdout", new=out_buf):
                self.assertEqual(hdr_aud.main(["--generate-baseline", "api"]), 0)
                self.assertIn("Content-Security-Policy", out_buf.getvalue())
                self.assertEqual(hdr_aud.main([str(good_file), "--profile", "strict-spa"]), 0)
                self.assertEqual(hdr_aud.main([str(bad_file), "--fail-on", "HIGH"]), 1)

            with patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(hdr_aud.main([str(broken_file)]), 2)
                self.assertEqual(hdr_aud.main([]), 2)

    def test_66_deterministic_report_ordering(self) -> None:
        raw = (
            "Server: nginx/1.22.0\n"
            "X-XSS-Protection: 1; mode=block\n"
            "Access-Control-Allow-Origin: *\n"
            "Access-Control-Allow-Credentials: true\n"
        )
        r1 = hdr_aud.format_json_report(hdr_aud.HttpSecurityHeadersAuditor().audit(raw))
        r2 = hdr_aud.format_json_report(hdr_aud.HttpSecurityHeadersAuditor().audit(raw))
        self.assertEqual(r1, r2)


if __name__ == "__main__":
    unittest.main()
