#!/usr/bin/env python3
"""
test_pg_rls_migration_suite.py — Comprehensive Zero-Dependency Unittest Suite.

Verifies all 60 deterministic rules:
  - PGRLS-001 .. PGRLS-020 (20 RLS & Supabase rules, TP + clean negative)
  - PGMIG-001 .. PGMIG-020 (20 migration safety & SQLi rules, TP + clean negative)
  - PGCFG-001 .. PGCFG-015 (15 pg_hba/postgresql/env/config.toml rules, TP + clean negative)
  - PGCROSS-001 .. PGCROSS-005 (5 cross-layer correlation rules)
Plus SQL lexer edge cases, OASIS SARIF 2.1.0 schema validation, and CLI exit codes 0/1/2.

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pg_rls_migration_suite.py
"""

from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Set

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pg_hba_config_auditor import CONFIG_RULES, PgHbaConfigAuditor
from pg_migration_auditor import MIGRATION_RULES, PgMigrationAuditor
from pg_rls_auditor import (
    PgRlsAuditor,
    RLS_RULES,
    split_sql_statements,
)
from pg_zero_trust_gate_cli import (
    ALL_RULES,
    CROSS_LAYER_RULES,
    audit_workspace,
    correlate_cross_layer,
    generate_json_report,
    generate_markdown_report,
    generate_sarif_2_1_0,
    main as cli_main,
)


def _make_fake_jwt(role: str) -> str:
    """Construct a syntactically valid unsigned test JWT payload for unit tests."""
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(
        json.dumps({"iss": "supabase", "role": role, "exp": 1999999999}).encode()
    ).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(b"0123456789abcdef0123456789abcdef").decode().rstrip("=")
    return f"{hdr}.{pay}.{sig}"


def _rule_ids(findings) -> Set[str]:
    return {f.rule_id for f in findings}


class TestSqlLexerAndCatalog(unittest.TestCase):
    """Tests for PostgreSQL-aware SQL lexer and 60-rule catalog integrity."""

    def test_01_catalog_contains_exact_60_rules(self) -> None:
        self.assertEqual(len(RLS_RULES), 20)
        self.assertEqual(len(MIGRATION_RULES), 20)
        self.assertEqual(len(CONFIG_RULES), 15)
        self.assertEqual(len(CROSS_LAYER_RULES), 5)
        self.assertEqual(len(ALL_RULES), 60)

    def test_02_lexer_ignores_semicolons_in_comments_and_strings(self) -> None:
        sql = """
        -- comment with ; semicolon
        /* outer /* nested ; comment */ still comment ; */
        SELECT 'hello; world ''escaped;''';
        SELECT "weird;ident" FROM public.items;
        """
        stmts = split_sql_statements(sql)
        self.assertEqual(len(stmts), 2)
        self.assertIn("hello; world", stmts[0].cleaned)
        self.assertIn('"weird;ident"', stmts[1].cleaned)

    def test_03_lexer_preserves_dollar_quoted_plpgsql_blocks(self) -> None:
        sql = """
        CREATE FUNCTION public.demo() RETURNS void LANGUAGE plpgsql AS $fn$
        BEGIN
            PERFORM 1;
            PERFORM 2;
        END;
        $fn$;
        SELECT 1;
        """
        stmts = split_sql_statements(sql)
        self.assertEqual(len(stmts), 2)
        self.assertIn("PERFORM 2;", stmts[0].cleaned)
        self.assertEqual(stmts[1].cleaned, "SELECT 1")

    def test_04_lexer_tracks_accurate_line_numbers_and_leading_comments(self) -> None:
        sql = "\n\n-- @sensitive\nCREATE TABLE public.items (id uuid PRIMARY KEY);\n"
        stmts = split_sql_statements(sql)
        self.assertEqual(len(stmts), 1)
        self.assertEqual(stmts[0].start_line, 4)
        self.assertIn("@sensitive", stmts[0].leading_comments)


class TestPgRlsAuditorRules(unittest.TestCase):
    """Tests for PGRLS-001 through PGRLS-020 (true positives and clean negatives)."""

    def setUp(self) -> None:
        self.auditor = PgRlsAuditor()

    def test_05_pgrls_001_detects_missing_enable_rls(self) -> None:
        sql = "CREATE TABLE public.widgets (id uuid PRIMARY KEY, name text);"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-001", ids)

    def test_06_pgrls_001_clean_when_enable_rls_present(self) -> None:
        sql = """
        CREATE TABLE public.widgets (id uuid PRIMARY KEY, name text);
        ALTER TABLE public.widgets ENABLE ROW LEVEL SECURITY;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-001", ids)

    def test_07_pgrls_002_detects_sensitive_table_missing_force_rls(self) -> None:
        sql = """
        CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
        ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-002", ids)

    def test_08_pgrls_002_clean_when_force_rls_present(self) -> None:
        sql = """
        CREATE TABLE public.invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
        ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-002", ids)

    def test_09_pgrls_003_detects_always_true_using(self) -> None:
        sql = """
        CREATE TABLE public.notes (id uuid PRIMARY KEY);
        ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY open_read ON public.notes FOR SELECT TO authenticated USING (true);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-003", ids)

    def test_10_pgrls_003_allows_annotated_public_catalog_select(self) -> None:
        sql = """
        CREATE TABLE public.plans (id uuid PRIMARY KEY);
        ALTER TABLE public.plans ENABLE ROW LEVEL SECURITY;
        -- pg-rls: allow-public-read
        CREATE POLICY catalog_read ON public.plans FOR SELECT TO anon, authenticated USING (true);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-003", ids)

    def test_11_pgrls_004_detects_always_true_with_check(self) -> None:
        sql = """
        CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);
        ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY open_insert ON public.notes FOR INSERT TO authenticated WITH CHECK (1 = 1);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-004", ids)

    def test_12_pgrls_004_clean_with_scoped_with_check(self) -> None:
        sql = """
        CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);
        CREATE INDEX idx_notes_user ON public.notes (user_id);
        ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own_all ON public.notes FOR ALL TO authenticated
          USING (user_id = (SELECT auth.uid()))
          WITH CHECK (user_id = (SELECT auth.uid()));
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertEqual(ids, set())

    def test_13_pgrls_005_detects_auth_uid_missing_to_authenticated(self) -> None:
        sql = """
        CREATE POLICY p1 ON public.docs FOR SELECT USING (user_id = (SELECT auth.uid()));
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-005", ids)

    def test_14_pgrls_005_detects_auth_jwt_targeting_anon(self) -> None:
        sql = """
        CREATE POLICY p1 ON public.docs FOR SELECT TO anon, authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-005", ids)

    def test_15_pgrls_006_detects_user_metadata_in_policy(self) -> None:
        sql = """
        CREATE POLICY admin_read ON public.docs FOR SELECT TO authenticated
          USING (((SELECT auth.jwt()) -> 'user_metadata' ->> 'role') = 'admin');
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-006", ids)

    def test_16_pgrls_006_detects_raw_user_meta_data_in_security_definer(self) -> None:
        sql = """
        CREATE FUNCTION public.is_admin() RETURNS boolean
        LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$
          SELECT (raw_user_meta_data ->> 'role') = 'admin' FROM auth.users WHERE id = auth.uid();
        $$;
        REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-006", ids)

    def test_17_pgrls_006_clean_with_app_metadata(self) -> None:
        sql = """
        CREATE POLICY admin_read ON public.docs FOR SELECT TO authenticated
          USING (((SELECT auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin');
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-006", ids)

    def test_18_pgrls_007_detects_security_definer_without_search_path(self) -> None:
        sql = """
        CREATE FUNCTION public.get_secret() RETURNS text
        LANGUAGE sql SECURITY DEFINER AS $$ SELECT 'ok'; $$;
        REVOKE ALL ON FUNCTION public.get_secret() FROM PUBLIC;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-007", ids)

    def test_19_pgrls_007_clean_with_pinned_search_path(self) -> None:
        sql = """
        CREATE FUNCTION public.get_secret() RETURNS text
        LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT 'ok'; $$;
        REVOKE ALL ON FUNCTION public.get_secret() FROM PUBLIC;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-007", ids)
        self.assertNotIn("PGRLS-016", ids)

    def test_20_pgrls_008_detects_view_missing_security_invoker(self) -> None:
        sql = "CREATE VIEW public.v_invoices AS SELECT id, total FROM public.invoices;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-008", ids)

    def test_21_pgrls_008_clean_with_security_invoker_true(self) -> None:
        sql = (
            "CREATE VIEW public.v_invoices WITH (security_invoker = true) "
            "AS SELECT id, total FROM public.invoices;"
        )
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-008", ids)

    def test_22_pgrls_009_detects_grant_all_to_anon_or_public(self) -> None:
        sql = "GRANT ALL PRIVILEGES ON TABLE public.invoices TO anon;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-009", ids)

    def test_23_pgrls_009_clean_select_grant_to_authenticated(self) -> None:
        sql = "GRANT SELECT, INSERT ON TABLE public.invoices TO authenticated;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-009", ids)

    def test_24_pgrls_010_detects_bypassrls_and_superuser(self) -> None:
        sql = "CREATE ROLE app_worker LOGIN BYPASSRLS;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-010", ids)

    def test_25_pgrls_010_clean_nobypassrls_nosuperuser(self) -> None:
        sql = "CREATE ROLE app_worker LOGIN NOSUPERUSER NOBYPASSRLS;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-010", ids)

    def test_26_pgrls_011_detects_update_policy_without_with_check(self) -> None:
        sql = """
        CREATE POLICY upd_docs ON public.docs FOR UPDATE TO authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-011", ids)

    def test_27_pgrls_011_clean_update_policy_with_check(self) -> None:
        sql = """
        CREATE POLICY upd_docs ON public.docs FOR UPDATE TO authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
          WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-011", ids)

    def test_28_pgrls_012_detects_current_setting_without_nullif(self) -> None:
        sql = """
        CREATE POLICY tenant_iso ON public.orders FOR SELECT TO app_user
          USING (tenant_id = current_setting('app.tenant_id', true)::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-012", ids)

    def test_29_pgrls_012_clean_with_nullif_guard(self) -> None:
        sql = """
        CREATE POLICY tenant_iso ON public.orders FOR SELECT TO app_user
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-012", ids)

    def test_30_pgrls_013_detects_storage_objects_missing_prefix_isolation(self) -> None:
        sql = """
        CREATE POLICY bucket_read ON storage.objects FOR SELECT TO authenticated
          USING (bucket_id = 'avatars');
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-013", ids)

    def test_31_pgrls_013_clean_storage_objects_with_foldername(self) -> None:
        sql = """
        CREATE POLICY bucket_read ON storage.objects FOR SELECT TO authenticated
          USING (bucket_id = 'avatars' AND (storage.foldername(name))[1] = (SELECT auth.uid()::text));
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-013", ids)

    def test_32_pgrls_014_detects_unindexed_rls_predicate_column(self) -> None:
        sql = """
        CREATE TABLE public.items (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
        ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
        CREATE POLICY p_all ON public.items FOR ALL TO authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
          WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-014", ids)

    def test_33_pgrls_014_clean_when_leading_index_exists(self) -> None:
        sql = """
        CREATE TABLE public.items (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
        CREATE INDEX CONCURRENTLY idx_items_tenant ON public.items (tenant_id, id);
        ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
        CREATE POLICY p_all ON public.items FOR ALL TO authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
          WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-014", ids)

    def test_34_pgrls_015_detects_permissive_or_bypass(self) -> None:
        sql = """
        CREATE POLICY leaky ON public.items FOR SELECT TO authenticated
          USING (user_id = (SELECT auth.uid()) OR auth.role() = 'anon');
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-015", ids)

    def test_35_pgrls_016_detects_security_definer_execute_not_revoked(self) -> None:
        sql = """
        CREATE FUNCTION public.rotate_key() RETURNS void
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$ BEGIN END; $$;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-016", ids)

    def test_36_pgrls_017_detects_public_materialized_view(self) -> None:
        sql = "CREATE MATERIALIZED VIEW public.mv_revenue AS SELECT tenant_id, sum(total) FROM public.invoices GROUP BY 1;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-017", ids)

    def test_37_pgrls_017_clean_private_schema_materialized_view(self) -> None:
        sql = "CREATE MATERIALIZED VIEW analytics.mv_revenue AS SELECT tenant_id, sum(total) FROM public.invoices GROUP BY 1;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-017", ids)

    def test_38_pgrls_018_detects_realtime_publication_without_rls(self) -> None:
        sql = """
        CREATE TABLE public.chats (id uuid PRIMARY KEY, body text);
        ALTER PUBLICATION supabase_realtime ADD TABLE public.chats;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-018", ids)

    def test_39_pgrls_018_clean_realtime_publication_with_rls(self) -> None:
        sql = """
        CREATE TABLE public.chats (id uuid PRIMARY KEY, user_id uuid);
        ALTER TABLE public.chats ENABLE ROW LEVEL SECURITY;
        ALTER PUBLICATION supabase_realtime ADD TABLE public.chats;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-018", ids)

    def test_40_pgrls_019_detects_unwrapped_auth_uid(self) -> None:
        sql = """
        CREATE POLICY p_sel ON public.items FOR SELECT TO authenticated
          USING (user_id = auth.uid());
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-019", ids)

    def test_41_pgrls_019_clean_initplan_wrapped_auth_uid(self) -> None:
        sql = """
        CREATE POLICY p_sel ON public.items FOR SELECT TO authenticated
          USING (user_id = (SELECT auth.uid()));
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGRLS-019", ids)

    def test_42_pgrls_020_detects_restrictive_only_deadlock(self) -> None:
        sql = """
        CREATE TABLE public.projects (id uuid PRIMARY KEY, tenant_id uuid);
        CREATE INDEX idx_proj_tenant ON public.projects (tenant_id);
        ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant_guard ON public.projects AS RESTRICTIVE FOR ALL TO authenticated
          USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
          WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-020", ids)

    def test_43_pgrls_020_detects_missing_delete_policy(self) -> None:
        sql = """
        CREATE TABLE public.projects (id uuid PRIMARY KEY, user_id uuid);
        CREATE INDEX idx_proj_user ON public.projects (user_id);
        ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
        CREATE POLICY p_sel ON public.projects FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()));
        CREATE POLICY p_ins ON public.projects FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()));
        CREATE POLICY p_upd ON public.projects FOR UPDATE TO authenticated USING (user_id = (SELECT auth.uid())) WITH CHECK (user_id = (SELECT auth.uid()));
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGRLS-020", ids)

    def test_44_pgrls_cross_file_migration_correlation(self) -> None:
        doc1 = ("001_create.sql", "CREATE TABLE public.orders (id uuid PRIMARY KEY, tenant_id uuid);")
        doc2 = (
            "002_rls.sql",
            """
            CREATE INDEX idx_orders_t ON public.orders (tenant_id);
            ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;
            CREATE POLICY p_all ON public.orders FOR ALL TO authenticated
              USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
              WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
            """,
        )
        findings = self.auditor.audit_documents([doc1, doc2])
        self.assertEqual(findings, [])


class TestPgMigrationAuditorRules(unittest.TestCase):
    """Tests for PGMIG-001 through PGMIG-020 (true positives and clean negatives)."""

    def setUp(self) -> None:
        self.auditor = PgMigrationAuditor()

    def test_45_pgmig_001_detects_missing_lock_timeout(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders ADD COLUMN notes text;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-001", ids)
        self.assertNotIn("PGMIG-002", ids)

    def test_46_pgmig_002_detects_missing_statement_timeout(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        ALTER TABLE public.orders ADD COLUMN notes text;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-002", ids)
        self.assertNotIn("PGMIG-001", ids)

    def test_47_pgmig_003_detects_non_concurrent_create_and_drop_index(self) -> None:
        sql = """
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        CREATE INDEX idx_orders_created ON public.orders (created_at);
        DROP INDEX idx_orders_old;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-003"]
        self.assertEqual(len(findings), 2)

    def test_48_pgmig_003_clean_concurrent_index_outside_tx(self) -> None:
        sql = """
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        CREATE INDEX CONCURRENTLY idx_orders_created ON public.orders (created_at);
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertEqual(ids, set())

    def test_49_pgmig_004_detects_volatile_default_and_alter_type(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders ADD COLUMN tracking_id uuid DEFAULT gen_random_uuid();
        ALTER TABLE public.orders ALTER COLUMN amount TYPE numeric(18, 4);
        COMMIT;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-004"]
        self.assertEqual(len(findings), 2)

    def test_50_pgmig_004_clean_constant_default(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders ADD COLUMN status text DEFAULT 'pending';
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertEqual(ids, set())

    def test_51_pgmig_005_detects_add_constraint_without_not_valid(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders ADD CONSTRAINT chk_pos CHECK (amount > 0);
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-005", ids)

    def test_52_pgmig_005_clean_with_not_valid_and_validate(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders ADD CONSTRAINT chk_pos CHECK (amount > 0) NOT VALID;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-005", ids)

    def test_53_pgmig_006_detects_destructive_drop_and_truncate_cascade(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        DROP TABLE public.legacy_orders;
        TRUNCATE TABLE public.tmp_events CASCADE;
        COMMIT;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-006"]
        self.assertEqual(len(findings), 2)

    def test_54_pgmig_006_clean_with_approval_marker(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        -- pg-mig: approved-destructive
        DROP TABLE public.legacy_orders;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-006", ids)

    def test_55_pgmig_007_detects_drop_column_without_guard(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        ALTER TABLE public.orders DROP COLUMN old_flag;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-007", ids)

    def test_56_pgmig_007_clean_drop_column_with_deprecation_marker(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        -- pg-mig: column-deprecated
        ALTER TABLE public.orders DROP COLUMN old_flag;
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-007", ids)

    def test_57_pgmig_008_detects_grant_all_on_schema_public_to_public(self) -> None:
        sql = "GRANT ALL ON SCHEMA public TO PUBLIC;"
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-008", ids)

    def test_58_pgmig_009_detects_plpgsql_execute_concat_sqli(self) -> None:
        sql = """
        CREATE FUNCTION public.find_user(u text) RETURNS void LANGUAGE plpgsql AS $$
        BEGIN
          EXECUTE 'DELETE FROM public.users WHERE username = ''' || u || '''';
        END;
        $$;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-009", ids)

    def test_59_pgmig_009_clean_plpgsql_execute_format_and_using(self) -> None:
        sql = """
        CREATE FUNCTION public.find_user(tbl text, u text) RETURNS void LANGUAGE plpgsql AS $$
        BEGIN
          EXECUTE format('DELETE FROM %I WHERE username = $1', tbl) USING u;
        END;
        $$;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-009", ids)

    def test_60_pgmig_010_detects_weak_md5_password_hash(self) -> None:
        sql = """
        SET statement_timeout = '10s';
        UPDATE public.users SET password_hash = md5('secret123') WHERE id = 1;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-010", ids)

    def test_61_pgmig_010_clean_pgcrypto_bcrypt(self) -> None:
        sql = """
        SET statement_timeout = '10s';
        UPDATE public.users SET password_hash = crypt('secret123', gen_salt('bf', 12)) WHERE id = 1;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-010", ids)

    def test_62_pgmig_011_detects_hardcoded_dsn_password_and_service_role_jwt(self) -> None:
        sr_jwt = _make_fake_jwt("service_role")
        sql = f"""
        CREATE ROLE svc_bot LOGIN PASSWORD 'SuperSecretPassword99!';
        SELECT 'postgresql://admin:TopSecret123@db.prod.internal:5432/app';
        SELECT '{sr_jwt}';
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-011"]
        self.assertEqual(len(findings), 3)

    def test_63_pgmig_012_detects_disable_trigger_all_and_replica_role(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        SET session_replication_role = 'replica';
        ALTER TABLE public.invoices DISABLE TRIGGER ALL;
        COMMIT;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-012"]
        self.assertEqual(len(findings), 2)

    def test_64_pgmig_013_detects_unbalanced_set_role_and_default_privs_public(self) -> None:
        sql = """
        SET ROLE migration_admin;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-013"]
        self.assertEqual(len(findings), 2)

    def test_65_pgmig_013_clean_balanced_set_reset_role(self) -> None:
        sql = """
        SET ROLE migration_admin;
        RESET ROLE;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-013", ids)

    def test_66_pgmig_014_detects_unbounded_update_and_delete(self) -> None:
        sql = """
        SET statement_timeout = '10s';
        UPDATE public.users SET active = false;
        DELETE FROM public.sessions;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-014"]
        self.assertEqual(len(findings), 2)

    def test_67_pgmig_014_clean_scoped_where_clause(self) -> None:
        sql = """
        SET statement_timeout = '10s';
        DELETE FROM public.sessions WHERE expires_at < now();
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-014", ids)

    def test_68_pgmig_015_detects_vacuum_full(self) -> None:
        sql = """
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        VACUUM FULL public.orders;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-015", ids)

    def test_69_pgmig_016_detects_unlogged_financial_or_audit_table(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        CREATE UNLOGGED TABLE public.payment_ledger (id uuid PRIMARY KEY);
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-016", ids)

    def test_70_pgmig_016_clean_unlogged_ephemeral_cache_table(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        CREATE UNLOGGED TABLE public.ephemeral_rate_cache (k text PRIMARY KEY);
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertNotIn("PGMIG-016", ids)

    def test_71_pgmig_017_detects_untrusted_language_and_copy_program(self) -> None:
        sql = """
        CREATE LANGUAGE plpython3u;
        COPY public.logs FROM PROGRAM 'cat /etc/passwd';
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-017"]
        self.assertEqual(len(findings), 2)

    def test_72_pgmig_018_detects_fdw_plaintext_password(self) -> None:
        sql = """
        CREATE USER MAPPING FOR app_user SERVER remote_pg
          OPTIONS (user 'etl', password 'PlaintextFdwPassword!');
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-018", ids)

    def test_73_pgmig_019_detects_alter_system_disabling_fsync_and_row_security(self) -> None:
        sql = """
        ALTER SYSTEM SET fsync = off;
        ALTER DATABASE prod SET row_security = off;
        """
        findings = [f for f in self.auditor.audit_sql(sql) if f.rule_id == "PGMIG-019"]
        self.assertEqual(len(findings), 2)

    def test_74_pgmig_020_detects_concurrently_inside_begin_commit(self) -> None:
        sql = """
        BEGIN;
        SET LOCAL lock_timeout = '2s';
        SET LOCAL statement_timeout = '30s';
        CREATE INDEX CONCURRENTLY idx_orders_t ON public.orders (tenant_id);
        COMMIT;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-020", ids)

    def test_75_pgmig_020_detects_multi_ddl_missing_transaction_boundary(self) -> None:
        sql = """
        SET lock_timeout = '2s';
        SET statement_timeout = '30s';
        ALTER TABLE public.orders ADD COLUMN a text;
        ALTER TABLE public.orders ADD COLUMN b text;
        """
        ids = _rule_ids(self.auditor.audit_sql(sql))
        self.assertIn("PGMIG-020", ids)


class TestPgHbaConfigAuditorRules(unittest.TestCase):
    """Tests for PGCFG-001 through PGCFG-015 across pg_hba, postgresql.conf, .env, config.toml."""

    def setUp(self) -> None:
        self.auditor = PgHbaConfigAuditor()

    def test_76_pgcfg_001_detects_trust_auth(self) -> None:
        hba = "local all all trust\n"
        ids = _rule_ids(self.auditor.audit_pg_hba(hba))
        self.assertIn("PGCFG-001", ids)

    def test_77_pgcfg_002_detects_password_and_md5_auth(self) -> None:
        hba = (
            "hostssl appdb app_user 10.0.0.0/24 md5\n"
            "hostssl appdb app_user 10.0.1.0/24 password\n"
        )
        findings = [f for f in self.auditor.audit_pg_hba(hba) if f.rule_id == "PGCFG-002"]
        self.assertEqual(len(findings), 2)

    def test_78_pgcfg_003_detects_non_tls_host_on_external_cidr(self) -> None:
        hba = "host appdb app_user 0.0.0.0/0 scram-sha-256\n"
        ids = _rule_ids(self.auditor.audit_pg_hba(hba))
        self.assertIn("PGCFG-003", ids)

    def test_79_pgcfg_003_allows_hostnossl_reject_rule(self) -> None:
        hba = (
            "local all postgres peer\n"
            "hostnossl all all 0.0.0.0/0 reject\n"
            "hostssl appdb app_user 10.10.0.0/24 scram-sha-256\n"
        )
        self.assertEqual(self.auditor.audit_pg_hba(hba), [])

    def test_80_pgcfg_004_detects_remote_postgres_superuser_login(self) -> None:
        hba = "hostssl all postgres 10.0.0.0/8 scram-sha-256\n"
        ids = _rule_ids(self.auditor.audit_pg_hba(hba))
        self.assertIn("PGCFG-004", ids)

    def test_81_pgcfg_005_to_011_and_015_postgresql_conf_insecure(self) -> None:
        conf = """
        ssl = off
        ssl_min_protocol_version = 'TLSv1.2'
        ssl_ciphers = 'HIGH:RC4:3DES'
        listen_addresses = '*'
        password_encryption = 'md5'
        row_security = off
        statement_timeout = 0
        log_connections = off
        shared_preload_libraries = 'pg_stat_statements'
        log_line_prefix = '%m [%p] '
        """
        ids = _rule_ids(self.auditor.audit_postgresql_conf(conf))
        for expected in (
            "PGCFG-005",
            "PGCFG-006",
            "PGCFG-007",
            "PGCFG-008",
            "PGCFG-009",
            "PGCFG-010",
            "PGCFG-011",
            "PGCFG-015",
        ):
            self.assertIn(expected, ids)

    def test_82_postgresql_conf_hardened_baseline_zero_findings(self) -> None:
        conf = """
        ssl = on
        ssl_min_protocol_version = 'TLSv1.3'
        ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES:!RC4'
        listen_addresses = '10.10.0.5'
        password_encryption = 'scram-sha-256'
        row_security = on
        statement_timeout = '30s'
        idle_in_transaction_session_timeout = '60s'
        log_connections = on
        log_disconnections = on
        shared_preload_libraries = 'pg_stat_statements, pgaudit'
        log_line_prefix = '%m [%p] %q%u@%d/%a %h '
        """
        self.assertEqual(self.auditor.audit_postgresql_conf(conf), [])

    def test_83_pgcfg_012_detects_client_public_service_role_and_db_url(self) -> None:
        sr_jwt = _make_fake_jwt("service_role")
        env_txt = f"""
        NEXT_PUBLIC_SUPABASE_KEY={sr_jwt}
        VITE_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abcdef1234567890
        """
        findings = [f for f in self.auditor.audit_env(env_txt) if f.rule_id == "PGCFG-012"]
        self.assertEqual(len(findings), 2)

    def test_84_pgcfg_012_clean_anon_key_in_next_public(self) -> None:
        anon_jwt = _make_fake_jwt("anon")
        env_txt = f"""
        NEXT_PUBLIC_SUPABASE_ANON_KEY={anon_jwt}
        DATABASE_URL=postgresql://app:pw@db.prod.example.com:5432/app?sslmode=verify-full
        """
        self.assertEqual(self.auditor.audit_env(env_txt), [])

    def test_85_pgcfg_013_detects_weak_sslmode_and_missing_sslmode(self) -> None:
        env_txt = """
        DATABASE_URL=postgresql://app:pw@db.prod.example.com:5432/app?sslmode=disable
        DIRECT_URL=postgres://app:pw@db.prod.example.com:5432/app
        """
        findings = [f for f in self.auditor.audit_env(env_txt) if f.rule_id == "PGCFG-013"]
        self.assertEqual(len(findings), 2)

    def test_86_pgcfg_014_detects_supabase_config_toml_weaknesses(self) -> None:
        toml = """
        [api]
        schemas = ["public", "auth", "vault"]

        [auth]
        enable_anonymous_sign_ins = true

        [functions.billing-webhook]
        verify_jwt = false
        """
        findings = [f for f in self.auditor.audit_supabase_toml(toml) if f.rule_id == "PGCFG-014"]
        self.assertEqual(len(findings), 3)

    def test_87_pgcfg_014_clean_hardened_supabase_config_toml(self) -> None:
        toml = """
        [api]
        schemas = ["public"]

        [auth]
        enable_anonymous_sign_ins = false

        [functions.checkout]
        verify_jwt = true
        """
        self.assertEqual(self.auditor.audit_supabase_toml(toml), [])


class TestCrossLayerSarifAndCli(unittest.TestCase):
    """Tests for PGCROSS-001..005, OASIS SARIF 2.1.0 output, and CLI exit codes 0/1/2."""

    def test_88_pgcross_001_rls_nullification_correlation(self) -> None:
        rls_f = PgRlsAuditor().audit_sql("CREATE ROLE app_svc BYPASSRLS;")
        cfg_f = PgHbaConfigAuditor().audit_postgresql_conf("row_security = off\n")
        cross = correlate_cross_layer(rls_f + cfg_f)
        self.assertIn("PGCROSS-001", _rule_ids(cross))

    def test_89_pgcross_002_service_role_takeover_correlation(self) -> None:
        rls_f = PgRlsAuditor().audit_sql("CREATE TABLE public.invoices (id uuid PRIMARY KEY);")
        env_f = PgHbaConfigAuditor().audit_env(
            f"NEXT_PUBLIC_KEY={_make_fake_jwt('service_role')}\n"
        )
        cross = correlate_cross_layer(rls_f + env_f)
        self.assertIn("PGCROSS-002", _rule_ids(cross))

    def test_90_pgcross_003_wire_interception_correlation(self) -> None:
        hba_f = PgHbaConfigAuditor().audit_pg_hba("host all all 0.0.0.0/0 md5\n")
        cross = correlate_cross_layer(hba_f)
        self.assertIn("PGCROSS-003", _rule_ids(cross))

    def test_91_pgcross_004_anonymous_exfiltration_correlation(self) -> None:
        rls_f = PgRlsAuditor().audit_sql(
            """
            CREATE TABLE public.customers (id uuid PRIMARY KEY);
            ALTER PUBLICATION supabase_realtime ADD TABLE public.customers;
            """
        )
        cross = correlate_cross_layer(rls_f)
        self.assertIn("PGCROSS-004", _rule_ids(cross))

    def test_92_pgcross_005_lock_queue_outage_correlation(self) -> None:
        mig_f = PgMigrationAuditor().audit_sql("CREATE INDEX idx_big ON public.orders (user_id);")
        cross = correlate_cross_layer(mig_f)
        self.assertIn("PGCROSS-005", _rule_ids(cross))

    def test_93_sarif_2_1_0_schema_structure_and_fingerprints(self) -> None:
        findings = PgRlsAuditor().audit_sql("CREATE TABLE public.invoices (id uuid PRIMARY KEY);")
        sarif = generate_sarif_2_1_0(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 60)
        self.assertGreaterEqual(len(run["results"]), 2)
        first_res = run["results"][0]
        self.assertIn(first_res["level"], ("error", "warning", "note"))
        self.assertIn("primaryLocationLineHash", first_res["partialFingerprints"])
        self.assertEqual(len(first_res["partialFingerprints"]["primaryLocationLineHash"]), 32)

    def test_94_cli_exit_code_0_on_hardened_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "001_schema.sql").write_text(
                """
                BEGIN;
                SET LOCAL lock_timeout = '2s';
                SET LOCAL statement_timeout = '30s';
                CREATE TABLE public.invoices (
                    id uuid PRIMARY KEY,
                    tenant_id uuid NOT NULL
                );
                ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
                ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
                CREATE POLICY tenant_all ON public.invoices FOR ALL TO authenticated
                  USING (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid)
                  WITH CHECK (tenant_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'tenant_id')::uuid);
                COMMIT;
                """,
                encoding="utf-8",
            )
            (root / "002_idx.sql").write_text(
                """
                SET lock_timeout = '2s';
                SET statement_timeout = '30s';
                CREATE INDEX CONCURRENTLY idx_invoices_tenant ON public.invoices (tenant_id);
                """,
                encoding="utf-8",
            )
            (root / "pg_hba.conf").write_text(
                "local all postgres peer\nhostnossl all all 0.0.0.0/0 reject\n"
                "hostssl appdb app_user 10.0.0.0/24 scram-sha-256\n",
                encoding="utf-8",
            )
            (root / "postgresql.conf").write_text(
                "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n"
                "listen_addresses = '10.0.0.10'\npassword_encryption = 'scram-sha-256'\n"
                "row_security = on\nstatement_timeout = '30s'\n"
                "log_connections = on\nlog_disconnections = on\n"
                "shared_preload_libraries = 'pgaudit'\n"
                "log_line_prefix = '%m [%p] %u@%d %h '\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([str(root), "--format", "json", "--fail-on", "LOW"])
            self.assertEqual(rc, 0, msg=buf.getvalue())
            report = json.loads(buf.getvalue())
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["summary"]["total_findings"], 0)

    def test_95_cli_exit_code_1_and_sarif_file_output_on_vulnerable_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.sql").write_text(
                "CREATE TABLE public.users (id uuid PRIMARY KEY);\n"
                "CREATE INDEX idx_u ON public.users (id);\n",
                encoding="utf-8",
            )
            sarif_out = root / "out" / "results.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([str(root), "--format", "sarif", "-o", str(sarif_out)])
            self.assertEqual(rc, 1)
            self.assertTrue(sarif_out.exists())
            parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["version"], "2.1.0")
            res_rules = {r["ruleId"] for r in parsed["runs"][0]["results"]}
            self.assertIn("PGRLS-001", res_rules)
            self.assertIn("PGMIG-003", res_rules)
            self.assertIn("PGCROSS-005", res_rules)

    def test_96_cli_exit_code_2_on_missing_target_path(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli_main(["/nonexistent/path/that/does/not/exist.sql"])
        self.assertEqual(rc, 2)
        self.assertIn("does not exist", err.getvalue())

    def test_97_cli_markdown_output_and_fail_on_threshold_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Only a MEDIUM finding (PGRLS-019 unwrapped auth.uid)
            (root / "med.sql").write_text(
                "CREATE POLICY p ON public.docs FOR SELECT TO authenticated USING (user_id = auth.uid());\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_high = cli_main(
                    [str(root), "--no-migration", "--format", "markdown", "--fail-on", "HIGH"]
                )
            self.assertEqual(rc_high, 0)
            self.assertIn("PASS", buf.getvalue())
            self.assertIn("PGRLS-019", buf.getvalue())

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_med = cli_main(
                    [str(root), "--no-migration", "--format", "markdown", "--fail-on", "MEDIUM"]
                )
            self.assertEqual(rc_med, 1)
            self.assertIn("FAIL", buf2.getvalue())

    def test_98_json_and_markdown_report_helpers_handle_empty_findings(self) -> None:
        j = generate_json_report([], "HIGH")
        self.assertEqual(j["status"], "PASS")
        self.assertEqual(j["rule_catalog_size"], 60)
        md = generate_markdown_report([], "HIGH")
        self.assertIn("PASS", md)
        self.assertIn("60", md)

    def test_99_audit_workspace_respects_disable_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.sql").write_text("CREATE TABLE public.users (id uuid PRIMARY KEY);")
            (root / "pg_hba.conf").write_text("local all all trust\n")
            only_cfg = audit_workspace([root], enable_rls=False, enable_migration=False, enable_config=True)
            self.assertEqual(_rule_ids(only_cfg), {"PGCFG-001"})

    def test_100_cli_exit_code_2_on_invalid_arguments(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli_main(["--unknown-flag-xyz"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
