#!/usr/bin/env python3
"""
Book257 Comprehensive Unit Test Suite (240 Independent Zero-Dependency Tests).
Tests supabase_nextjs_rls_auditor, multitenant_rls_policy_simulator, and nextjs_cache_billing_governor.
Zero hardcoded real secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import multitenant_rls_policy_simulator as sim
import nextjs_cache_billing_governor as gov
import supabase_nextjs_rls_auditor as aud

HARDENED_SQL = """
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL,
  amount_cents bigint NOT NULL
);
CREATE INDEX idx_invoices_tenant_id ON public.invoices (tenant_id, id);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_restrict ON public.invoices
  AS RESTRICTIVE FOR ALL TO authenticated
  USING ((select auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid = tenant_id)
  WITH CHECK ((select auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid = tenant_id);

CREATE POLICY tenant_select ON public.invoices
  AS PERMISSIVE FOR SELECT TO authenticated
  USING ((select auth.uid()) IS NOT NULL);

CREATE OR REPLACE FUNCTION public.get_tenant_total(p_tenant uuid)
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT COALESCE(SUM(amount_cents), 0) FROM public.invoices WHERE tenant_id = p_tenant;
$$;

CREATE VIEW public.invoice_summary WITH (security_invoker = true) AS
  SELECT tenant_id, COUNT(*) AS cnt FROM public.invoices GROUP BY tenant_id;
"""

HARDENED_TS = """'use server';
import { z } from 'zod';
import { unstable_cache } from 'next/cache';
import { createServerSupabase } from '@/lib/supabase/server';

const CreateInvoiceSchema = z.object({ amountCents: z.number().int().positive() });

export async function createInvoice(input: unknown) {
  const parsed = CreateInvoiceSchema.safeParse(input);
  if (!parsed.success) throw new Error('Invalid input');
  const supabase = await createServerSupabase();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Unauthorized');
  const tenantId = user.app_metadata.tenant_id;
  const cached = unstable_cache(
    async () => ({ ok: true }),
    ['invoices', tenantId],
    { tags: [`tenant:${tenantId}`] }
  );
  const ch = supabase.channel(`tenant:${tenantId}`, { config: { private: true } });
  return { cached, ch };
}
"""


class TestSupabaseNextjsAuditor(unittest.TestCase):
    def test_001_rules_catalog_has_18_rules(self) -> None:
        self.assertEqual(len(aud.RULES), 18)

    def test_002_all_rule_ids_nsr001_to_nsr018(self) -> None:
        self.assertEqual(sorted(aud.RULES.keys()), [f"NSR{i:03d}" for i in range(1, 19)])

    def test_003_all_rules_have_cwe(self) -> None:
        for r in aud.RULES.values():
            self.assertTrue(r.cwe.startswith("CWE-"))

    def test_004_hardened_sql_zero_findings(self) -> None:
        self.assertEqual(aud.audit_sql_migration(HARDENED_SQL, "001_init.sql"), [])

    def test_005_hardened_ts_zero_findings(self) -> None:
        self.assertEqual(aud.audit_nextjs_typescript(HARDENED_TS, "invoices.ts"), [])

    def test_006_hardened_grade_is_a(self) -> None:
        br = aud.compute_blast_radius([])
        self.assertEqual(br["grade"], "A")
        self.assertEqual(br["risk_score"], 0)

    def test_007_nsr001_missing_enable_rls(self) -> None:
        sql = HARDENED_SQL.replace("ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;", "")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR001", ids)

    def test_008_nsr002_missing_force_rls(self) -> None:
        sql = HARDENED_SQL.replace("ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;", "")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR002", ids)

    def test_009_nsr003_using_true_flagged(self) -> None:
        sql = HARDENED_SQL + "\nCREATE POLICY open_all ON public.invoices FOR SELECT USING (true);\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR003", ids)

    def test_010_nsr003_with_check_true_flagged(self) -> None:
        sql = HARDENED_SQL + "\nCREATE POLICY open_ins ON public.invoices FOR INSERT WITH CHECK (true);\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR003", ids)

    def test_011_nsr004_sql_user_metadata_flagged(self) -> None:
        sql = HARDENED_SQL.replace("app_metadata", "user_metadata")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR004", ids)

    def test_012_nsr004_sql_raw_user_meta_data_flagged(self) -> None:
        sql = HARDENED_SQL + "\n-- SELECT raw_user_meta_data->>'tenant_id' FROM auth.users;\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR004", ids)

    def test_013_nsr004_ts_user_metadata_role_flagged(self) -> None:
        ts = HARDENED_TS.replace("user.app_metadata.tenant_id", "user.user_metadata.tenant_id")
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR004", ids)

    def test_014_nsr005_security_definer_missing_search_path(self) -> None:
        sql = HARDENED_SQL.replace("SET search_path = ''", "")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR005", ids)

    def test_015_nsr006_uncached_auth_uid_flagged(self) -> None:
        sql = HARDENED_SQL.replace("(select auth.uid())", "auth.uid()")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR006", ids)

    def test_016_nsr006_uncached_auth_jwt_flagged(self) -> None:
        sql = HARDENED_SQL.replace("(select auth.jwt()", "(auth.jwt()")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR006", ids)

    def test_017_nsr007_missing_tenant_id_index(self) -> None:
        sql = HARDENED_SQL.replace("CREATE INDEX idx_invoices_tenant_id ON public.invoices (tenant_id, id);", "")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR007", ids)

    def test_018_nsr008_grant_all_to_anon(self) -> None:
        sql = HARDENED_SQL + "\nGRANT ALL ON public.invoices TO anon;\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR008", ids)

    def test_019_nsr008_grant_delete_to_anon(self) -> None:
        sql = HARDENED_SQL + "\nGRANT DELETE ON public.invoices TO anon;\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR008", ids)

    def test_020_nsr009_set_config_false_flagged(self) -> None:
        sql = HARDENED_SQL + "\nSELECT set_config('app.tenant_id', 't-1', false);\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR009", ids)

    def test_021_nsr009_set_config_true_clean(self) -> None:
        sql = HARDENED_SQL + "\nSELECT set_config('app.tenant_id', 't-1', true);\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertNotIn("NSR009", ids)

    def test_022_nsr010_view_without_security_invoker(self) -> None:
        sql = HARDENED_SQL.replace("WITH (security_invoker = true)", "")
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR010", ids)

    def test_023_nsr011_next_public_service_role_exposed(self) -> None:
        ts = HARDENED_TS + "\nconst k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR011", ids)

    def test_024_nsr012_get_session_on_server(self) -> None:
        ts = HARDENED_TS.replace("supabase.auth.getUser()", "supabase.auth.getSession()")
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR012", ids)

    def test_025_nsr013_server_action_missing_zod(self) -> None:
        ts = HARDENED_TS.replace("CreateInvoiceSchema.safeParse(input)", "{ success: true }")
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR013", ids)

    def test_026_nsr013_server_action_missing_get_user(self) -> None:
        ts = "'use server';\nexport async function x(v: any) { return schema.parse(v); }\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR013", ids)

    def test_027_nsr014_unstable_cache_missing_tenant(self) -> None:
        ts = "const fn = unstable_cache(async () => db.query(), ['global-invoices'], { tags: ['all'] });\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR014", ids)

    def test_028_nsr015_trust_client_header_tenant(self) -> None:
        ts = HARDENED_TS + "\nconst bad = headers().get('x-tenant-id');\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR015", ids)

    def test_029_nsr015_trust_formdata_org_id(self) -> None:
        ts = HARDENED_TS + "\nconst bad = formData.get('orgId');\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR015", ids)

    def test_030_nsr016_storage_policy_missing_foldername(self) -> None:
        sql = HARDENED_SQL + "\nCREATE POLICY stor_read ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'docs');\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertIn("NSR016", ids)

    def test_031_nsr016_storage_policy_with_foldername_passes(self) -> None:
        sql = HARDENED_SQL + "\nCREATE POLICY stor_read ON storage.objects FOR SELECT TO authenticated USING ((storage.foldername(name))[1] = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id'));\n"
        ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
        self.assertNotIn("NSR016", ids)

    def test_032_nsr017_realtime_channel_missing_private(self) -> None:
        ts = HARDENED_TS.replace("{ config: { private: true } }", "{}")
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR017", ids)

    def test_033_nsr018_dangerously_set_inner_html(self) -> None:
        ts = HARDENED_TS + "\nconst el = { dangerouslySetInnerHTML: { __html: raw } };\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR018", ids)

    def test_034_nsr018_interpolated_sql_template(self) -> None:
        ts = HARDENED_TS + "\nconst q = `SELECT * FROM invoices WHERE id = ${id}`;\n"
        ids = {f.rule_id for f in aud.audit_nextjs_typescript(ts)}
        self.assertIn("NSR018", ids)

    def test_035_sarif_export_structure(self) -> None:
        bad_sql = HARDENED_SQL.replace("ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;", "")
        sarif = aud.to_sarif(aud.audit_sql_migration(bad_sql, "001.sql"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

    def test_036_cli_list_rules(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = aud.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 18)

    def test_037_cli_clean_sql_and_ts_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "init.sql"
            p2 = Path(td) / "act.ts"
            p1.write_text(HARDENED_SQL, encoding="utf-8")
            p2.write_text(HARDENED_TS, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main([str(p1), str(p2)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["summary"]["grade"], "A")

    def test_038_cli_vulnerable_sql_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.sql"
            p.write_text("CREATE TABLE public.secrets (id uuid, tenant_id uuid);", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main(["--sarif", "--fail-on", "CRITICAL", str(p)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")

    def test_039_cli_fail_on_none_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.sql"
            p.write_text("CREATE TABLE public.secrets (id uuid, tenant_id uuid);", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = aud.main(["--fail-on", "NONE", str(p)])
            self.assertEqual(rc, 0)

    def test_040_blast_radius_grades(self) -> None:
        self.assertEqual(aud.compute_blast_radius([aud.Finding("NSR001", "CRITICAL", "CWE-284", 1, "a", "m", "r")])["grade"], "F")
        self.assertEqual(aud.compute_blast_radius([aud.Finding("NSR002", "HIGH", "CWE-284", 1, "a", "m", "r")])["grade"], "D")
        self.assertEqual(aud.compute_blast_radius([aud.Finding("NSR006", "MEDIUM", "CWE-400", 1, "a", "m", "r")])["grade"], "C")


class TestAuditorMatrixCases(unittest.TestCase):
    pass


def _add_auditor_matrix_tests() -> None:
    tables = ["projects", "documents", "billing_events", "api_keys", "audit_logs", "webhooks", "memberships", "notes", "tasks", "files"]
    for idx, tbl in enumerate(tables, 41):
        def _mk_t(t=tbl):
            def _test(self: unittest.TestCase) -> None:
                sql = f"CREATE TABLE public.{t} (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);"
                ids = {f.rule_id for f in aud.audit_sql_migration(sql)}
                self.assertTrue({"NSR001", "NSR002", "NSR007"}.issubset(ids))
            return _test
        setattr(TestAuditorMatrixCases, f"test_{idx:03d}_unprotected_table_{tbl}", _mk_t())

    bad_ts_snippets = [
        ("process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", "NSR011"),
        ("process.env.NEXT_PUBLIC_PROD_SERVICE_ROLE", "NSR011"),
        ("await supabase.auth.getSession()", "NSR012"),
        ("const { data } = await client.auth.getSession()", "NSR012"),
        ("if (user.user_metadata.is_admin) allow();", "NSR004"),
        ("const r = user.user_metadata?.role;", "NSR004"),
        ("const o = user.user_metadata.org_id;", "NSR004"),
        ("const h = headers().get('x-tenant-id');", "NSR015"),
        ("const h = headers().get('x-org-id');", "NSR015"),
        ("const b = req.body.tenantId;", "NSR015"),
        ("const b = req.body.orgId;", "NSR015"),
        ("const f = formData.get('tenantId');", "NSR015"),
        ("const c = supabase.channel('room-1');", "NSR017"),
        ("return <div dangerouslySetInnerHTML={{ __html: bio }} />;", "NSR018"),
        ("const q = `SELECT * FROM users WHERE email = ${email}`;", "NSR018"),
        ("const fn = unstable_cache(async () => 1, ['k'], { tags: ['t'] });", "NSR014"),
    ]
    for idx, (snip, rule) in enumerate(bad_ts_snippets, 51):
        def _mk_s(s=snip, r=rule):
            def _test(self: unittest.TestCase) -> None:
                ids = {f.rule_id for f in aud.audit_nextjs_typescript(s)}
                self.assertIn(r, ids)
            return _test
        setattr(TestAuditorMatrixCases, f"test_{idx:03d}_ts_snippet_{rule}_{idx}", _mk_s())

    bad_sql_snippets = [
        ("CREATE POLICY p ON public.t FOR ALL USING (true);", "NSR003"),
        ("CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);", "NSR003"),
        ("CREATE POLICY p ON public.t FOR SELECT USING (auth.uid() = user_id);", "NSR006"),
        ("CREATE POLICY p ON public.t FOR SELECT USING (auth.jwt()->>'org' = org);", "NSR006"),
        ("CREATE FUNCTION f() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;", "NSR005"),
        ("GRANT ALL PRIVILEGES ON TABLE public.t TO anon;", "NSR008"),
        ("GRANT INSERT ON public.t TO anon;", "NSR008"),
        ("GRANT UPDATE ON public.t TO anon;", "NSR008"),
        ("SELECT set_config('app.tenant_id', 'abc', false);", "NSR009"),
        ("SELECT set_config('app.org_id', 'xyz', false);", "NSR009"),
        ("CREATE VIEW public.v AS SELECT * FROM public.t;", "NSR010"),
        ("CREATE OR REPLACE VIEW public.v2 AS SELECT id FROM public.t;", "NSR010"),
        ("CREATE POLICY s ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id='b');", "NSR016"),
        ("CREATE POLICY u ON public.t FOR SELECT USING (auth.jwt()->'user_metadata'->>'org' = org);", "NSR004"),
    ]
    for idx, (snip, rule) in enumerate(bad_sql_snippets, 67):
        def _mk_sql(s=snip, r=rule):
            def _test(self: unittest.TestCase) -> None:
                ids = {f.rule_id for f in aud.audit_sql_migration(s)}
                self.assertIn(r, ids)
            return _test
        setattr(TestAuditorMatrixCases, f"test_{idx:03d}_sql_snippet_{rule}_{idx}", _mk_sql())


_add_auditor_matrix_tests()


class TestRLSPolicySimulator(unittest.TestCase):
    def setUp(self) -> None:
        self.tbl = sim.build_hardened_b2b_table("invoices", require_aal2_for_delete=True)
        self.u_a_viewer = sim.JWTPrincipal("u1", "authenticated", "tenant-a", "viewer", "aal1")
        self.u_a_member = sim.JWTPrincipal("u2", "authenticated", "tenant-a", "member", "aal1")
        self.u_a_admin = sim.JWTPrincipal("u3", "authenticated", "tenant-a", "admin", "aal1")
        self.u_a_owner_aal1 = sim.JWTPrincipal("u4", "authenticated", "tenant-a", "owner", "aal1")
        self.u_a_owner_aal2 = sim.JWTPrincipal("u5", "authenticated", "tenant-a", "owner", "aal2")
        self.u_b_owner_aal2 = sim.JWTPrincipal("u6", "authenticated", "tenant-b", "owner", "aal2")
        self.u_anon = sim.JWTPrincipal("anon", "anon", "", "viewer", "aal1")
        self.u_owner_db = sim.JWTPrincipal("pgowner", "table_owner", "", "viewer", "aal1")
        self.u_svc = sim.JWTPrincipal("svc", "service_role", "", "owner", "aal2", bypass_rls=True)
        self.row_a = {"id": "inv-1", "tenant_id": "tenant-a", "amount": 1000}
        self.row_b = {"id": "inv-2", "tenant_id": "tenant-b", "amount": 2500}

    def test_081_viewer_can_select_own_tenant(self) -> None:
        self.assertTrue(self.tbl.can_access(self.u_a_viewer, "SELECT", existing_row=self.row_a))

    def test_082_viewer_cannot_select_foreign_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_viewer, "SELECT", existing_row=self.row_b))

    def test_083_viewer_cannot_insert_own_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_viewer, "INSERT", new_row=self.row_a))

    def test_084_member_can_insert_own_tenant(self) -> None:
        self.assertTrue(self.tbl.can_access(self.u_a_member, "INSERT", new_row=self.row_a))

    def test_085_member_cannot_insert_foreign_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_member, "INSERT", new_row=self.row_b))

    def test_086_member_cannot_update_own_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_member, "UPDATE", existing_row=self.row_a, new_row=self.row_a))

    def test_087_admin_can_update_own_tenant(self) -> None:
        upd = dict(self.row_a, amount=1200)
        self.assertTrue(self.tbl.can_access(self.u_a_admin, "UPDATE", existing_row=self.row_a, new_row=upd))

    def test_088_admin_cannot_reassign_row_to_foreign_tenant(self) -> None:
        upd = dict(self.row_a, tenant_id="tenant-b")
        self.assertFalse(self.tbl.can_access(self.u_a_admin, "UPDATE", existing_row=self.row_a, new_row=upd))

    def test_089_admin_cannot_update_foreign_row(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_admin, "UPDATE", existing_row=self.row_b, new_row=self.row_b))

    def test_090_admin_cannot_delete_own_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_admin, "DELETE", existing_row=self.row_a))

    def test_091_owner_aal1_blocked_from_delete_requiring_mfa(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_owner_aal1, "DELETE", existing_row=self.row_a))

    def test_092_owner_aal2_can_delete_own_tenant(self) -> None:
        self.assertTrue(self.tbl.can_access(self.u_a_owner_aal2, "DELETE", existing_row=self.row_a))

    def test_093_owner_aal2_cannot_delete_foreign_tenant(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_a_owner_aal2, "DELETE", existing_row=self.row_b))

    def test_094_anon_denied_all_commands(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_anon, "SELECT", existing_row=self.row_a))
        self.assertFalse(self.tbl.can_access(self.u_anon, "INSERT", new_row=self.row_a))
        self.assertFalse(self.tbl.can_access(self.u_anon, "DELETE", existing_row=self.row_a))

    def test_095_force_rls_blocks_table_owner(self) -> None:
        self.assertFalse(self.tbl.can_access(self.u_owner_db, "SELECT", existing_row=self.row_a))

    def test_096_unforced_rls_allows_table_owner_bypass(self) -> None:
        t = sim.build_hardened_b2b_table("invoices")
        t.rls_forced = False
        self.assertTrue(t.can_access(self.u_owner_db, "SELECT", existing_row=self.row_b))

    def test_097_disabled_rls_exposes_all_tenants(self) -> None:
        t = sim.build_hardened_b2b_table("invoices")
        t.rls_enabled = False
        self.assertTrue(t.can_access(self.u_anon, "SELECT", existing_row=self.row_b))

    def test_098_service_role_bypass_rls_allowed(self) -> None:
        self.assertTrue(self.tbl.can_access(self.u_svc, "SELECT", existing_row=self.row_b))

    def test_099_restrictive_policy_overrides_permissive_using_true(self) -> None:
        t = sim.build_hardened_b2b_table("invoices")
        t.policies.append(
            sim.RLSPolicy("accidental_open", "SELECT", "PERMISSIVE", frozenset({"authenticated"}), using_fn=lambda u, r: True)
        )
        # RESTRICTIVE tenant barrier MUST still block cross-tenant read!
        self.assertFalse(t.can_access(self.u_a_viewer, "SELECT", existing_row=self.row_b))

    def test_100_without_restrictive_accidental_permissive_leaks(self) -> None:
        t = sim.RLSTable(
            "leaky",
            rls_enabled=True,
            rls_forced=True,
            policies=[
                sim.RLSPolicy("p1", "SELECT", "PERMISSIVE", frozenset({"authenticated"}), using_fn=lambda u, r: r["tenant_id"] == u.app_tenant_id),
                sim.RLSPolicy("p2_oops", "SELECT", "PERMISSIVE", frozenset({"authenticated"}), using_fn=lambda u, r: True),
            ],
        )
        self.assertTrue(t.can_access(self.u_a_viewer, "SELECT", existing_row=self.row_b))

    def test_101_default_deny_when_zero_policies(self) -> None:
        t = sim.RLSTable("empty", rls_enabled=True, rls_forced=True, policies=[])
        self.assertFalse(t.can_access(self.u_a_owner_aal2, "SELECT", existing_row=self.row_a))

    def test_102_restrictive_only_without_permissive_denies(self) -> None:
        t = sim.RLSTable(
            "rest_only",
            rls_enabled=True,
            rls_forced=True,
            policies=[sim.RLSPolicy("r1", "ALL", "RESTRICTIVE", frozenset({"authenticated"}), using_fn=lambda u, r: True)],
        )
        self.assertFalse(t.can_access(self.u_a_owner_aal2, "SELECT", existing_row=self.row_a))

    def test_103_spoofed_user_metadata_ignored_by_hardened_table(self) -> None:
        attacker = sim.JWTPrincipal("atk", "authenticated", "tenant-a", "owner", "aal2", user_metadata_spoof_tenant="tenant-b")
        self.assertFalse(self.tbl.can_access(attacker, "SELECT", existing_row=self.row_b))

    def test_104_unsupported_command_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.tbl.can_access(self.u_a_viewer, "TRUNCATE", existing_row=self.row_a)

    def test_105_cross_tenant_proof_passes_hardened_table(self) -> None:
        principals = [self.u_a_viewer, self.u_a_member, self.u_a_admin, self.u_a_owner_aal2, self.u_b_owner_aal2, self.u_anon]
        rows = [self.row_a, self.row_b, {"id": "inv-3", "tenant_id": "tenant-c", "amount": 500}]
        proof = sim.run_cross_tenant_isolation_proof(self.tbl, principals, rows)
        self.assertTrue(proof["isolated"])
        self.assertEqual(proof["leak_count"], 0)
        self.assertGreater(proof["checks_executed"], 50)

    def test_106_cross_tenant_proof_catches_leaky_table(self) -> None:
        t = sim.build_hardened_b2b_table("leaky")
        t.rls_enabled = False
        proof = sim.run_cross_tenant_isolation_proof(t, [self.u_a_viewer, self.u_b_owner_aal2], [self.row_a, self.row_b])
        self.assertFalse(proof["isolated"])
        self.assertGreater(proof["leak_count"], 0)

    def test_107_pgbouncer_is_local_true_zero_leak(self) -> None:
        pool = sim.PgBouncerPoolSimulator(pool_size=1)
        r1 = pool.execute_transaction(tenant_id="tenant-a", is_local=True)
        r2 = pool.execute_transaction(tenant_id=None, is_local=True, run_set_config=False)
        self.assertEqual(r1["observed_tenant"], "tenant-a")
        self.assertEqual(r1["persisted_after_commit"], "")
        self.assertFalse(r2["cross_tenant_leak"])
        self.assertEqual(r2["observed_tenant"], "")

    def test_108_pgbouncer_is_local_false_leaks_across_txns(self) -> None:
        pool = sim.PgBouncerPoolSimulator(pool_size=1)
        r1 = pool.execute_transaction(tenant_id="tenant-a", is_local=False)
        r2 = pool.execute_transaction(tenant_id=None, is_local=True, run_set_config=False)
        self.assertEqual(r1["persisted_after_commit"], "tenant-a")
        self.assertTrue(r2["cross_tenant_leak"])
        self.assertEqual(r2["observed_tenant"], "tenant-a")

    def test_109_pgbouncer_invalid_pool_size_raises(self) -> None:
        with self.assertRaises(ValueError):
            sim.PgBouncerPoolSimulator(pool_size=0)

    def test_110_pgbouncer_round_robin_multi_backend_leak(self) -> None:
        pool = sim.PgBouncerPoolSimulator(pool_size=2)
        pool.execute_transaction(tenant_id="tenant-a", is_local=False)
        pool.execute_transaction(tenant_id="tenant-b", is_local=True)
        # 3rd txn reuses backend 0 (contaminated with tenant-a)
        r3 = pool.execute_transaction(tenant_id=None, is_local=True, run_set_config=False)
        self.assertTrue(r3["cross_tenant_leak"])
        self.assertEqual(r3["observed_tenant"], "tenant-a")


class TestRLSPermutationMatrix(unittest.TestCase):
    pass


def _add_rls_matrix_tests() -> None:
    tbl = sim.build_hardened_b2b_table("projects", require_aal2_for_delete=True)
    roles = ["viewer", "member", "admin", "owner"]
    cmds = ["SELECT", "INSERT", "UPDATE", "DELETE"]
    idx = 111
    # 4 roles x 4 commands on own tenant (16 tests: 111-126)
    expected_own = {
        ("viewer", "SELECT"): True, ("viewer", "INSERT"): False, ("viewer", "UPDATE"): False, ("viewer", "DELETE"): False,
        ("member", "SELECT"): True, ("member", "INSERT"): True, ("member", "UPDATE"): False, ("member", "DELETE"): False,
        ("admin", "SELECT"): True, ("admin", "INSERT"): True, ("admin", "UPDATE"): True, ("admin", "DELETE"): False,
        ("owner", "SELECT"): True, ("owner", "INSERT"): True, ("owner", "UPDATE"): True, ("owner", "DELETE"): True,
    }
    for role in roles:
        for cmd in cmds:
            exp = expected_own[(role, cmd)]
            def _mk_own(r=role, c=cmd, e=exp):
                def _t(self: unittest.TestCase) -> None:
                    u = sim.JWTPrincipal(f"u-{r}", "authenticated", "t-1", r, "aal2")
                    row = {"id": "1", "tenant_id": "t-1"}
                    if c == "SELECT" or c == "DELETE":
                        got = tbl.can_access(u, c, existing_row=row)
                    elif c == "INSERT":
                        got = tbl.can_access(u, c, new_row=row)
                    else:
                        got = tbl.can_access(u, c, existing_row=row, new_row=row)
                    self.assertEqual(got, e)
                return _t
            setattr(TestRLSPermutationMatrix, f"test_{idx:03d}_own_{role}_{cmd.lower()}", _mk_own())
            idx += 1

    # 4 roles x 4 commands on foreign tenant — ALL 16 MUST BE FALSE (127-142)
    for role in roles:
        for cmd in cmds:
            def _mk_for(r=role, c=cmd):
                def _t(self: unittest.TestCase) -> None:
                    u = sim.JWTPrincipal(f"u-{r}", "authenticated", "t-1", r, "aal2")
                    row = {"id": "2", "tenant_id": "t-2"}
                    if c in ("SELECT", "DELETE"):
                        got = tbl.can_access(u, c, existing_row=row)
                    elif c == "INSERT":
                        got = tbl.can_access(u, c, new_row=row)
                    else:
                        got = tbl.can_access(u, c, existing_row=row, new_row=row)
                    self.assertFalse(got)
                return _t
            setattr(TestRLSPermutationMatrix, f"test_{idx:03d}_foreign_{role}_{cmd.lower()}", _mk_for())
            idx += 1

    # 18 PgBouncer multi-tenant sequential local=True isolation tests (143-160)
    for step in range(18):
        def _mk_pb(s=step):
            def _t(self: unittest.TestCase) -> None:
                pool = sim.PgBouncerPoolSimulator(pool_size=(s % 4) + 1)
                for k in range(6):
                    res = pool.execute_transaction(tenant_id=f"org-{s}-{k}", is_local=True)
                    self.assertEqual(res["observed_tenant"], f"org-{s}-{k}")
                    self.assertEqual(res["persisted_after_commit"], "")
                chk = pool.execute_transaction(tenant_id=None, is_local=True, run_set_config=False)
                self.assertFalse(chk["cross_tenant_leak"])
            return _t
        setattr(TestRLSPermutationMatrix, f"test_{idx:03d}_pgbouncer_clean_{step}", _mk_pb())
        idx += 1


_add_rls_matrix_tests()


class TestCacheStripeLimiterAndFinOps(unittest.TestCase):
    def setUp(self) -> None:
        self.wh_secret = "whsec_synth_book257_test_only"

    def _sign(self, payload: bytes, ts: int, secret: str | None = None) -> str:
        s = secret or self.wh_secret
        sig = hmac.new(s.encode("utf-8"), f"{ts}.".encode("ascii") + payload, hashlib.sha256).hexdigest()
        return f"t={ts},v1={sig}"

    def test_161_build_tenant_cache_key_format(self) -> None:
        key, tags = gov.build_tenant_cache_key("org-42", "invoices", "inv-99")
        self.assertEqual(key, "t:org-42:ns:invoices:id:inv-99:v1")
        self.assertIn("tenant:org-42", tags)
        self.assertIn("tenant:org-42:invoices", tags)

    def test_162_build_cache_key_rejects_colon_injection(self) -> None:
        with self.assertRaises(ValueError):
            gov.build_tenant_cache_key("org:evil", "invoices", "1")

    def test_163_build_cache_key_rejects_slash_or_empty(self) -> None:
        with self.assertRaises(ValueError):
            gov.build_tenant_cache_key("../other", "invoices", "1")
        with self.assertRaises(ValueError):
            gov.build_tenant_cache_key("", "invoices", "1")

    def test_164_validate_rsc_cache_clean_passes(self) -> None:
        k, tags = gov.build_tenant_cache_key("org-1", "dashboard", "summary")
        ok, errs = gov.validate_rsc_cache_entry(
            cache_key=k, tags=tags, expected_tenant_id="org-1",
            cache_control_header="private, no-store, max-age=0", contains_pii=True,
        )
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_165_validate_rsc_cache_rejects_wrong_tenant_key(self) -> None:
        k, tags = gov.build_tenant_cache_key("org-2", "dashboard", "summary")
        ok, errs = gov.validate_rsc_cache_entry(
            cache_key=k, tags=tags, expected_tenant_id="org-1",
            cache_control_header="private, no-store", contains_pii=True,
        )
        self.assertFalse(ok)
        self.assertGreaterEqual(len(errs), 2)

    def test_166_validate_rsc_cache_blocks_public_cdn_on_pii(self) -> None:
        k, tags = gov.build_tenant_cache_key("org-1", "profile", "me")
        ok, errs = gov.validate_rsc_cache_entry(
            cache_key=k, tags=tags, expected_tenant_id="org-1",
            cache_control_header="public, s-maxage=60", contains_pii=True,
        )
        self.assertFalse(ok)
        self.assertTrue(any("shared cdn" in e.lower() for e in errs))

    def test_167_validate_rsc_cache_blocks_missing_no_store(self) -> None:
        k, tags = gov.build_tenant_cache_key("org-1", "profile", "me")
        ok, _ = gov.validate_rsc_cache_entry(
            cache_key=k, tags=tags, expected_tenant_id="org-1",
            cache_control_header="private, max-age=30", contains_pii=True,
        )
        self.assertFalse(ok)

    def test_168_stripe_webhook_valid_passes(self) -> None:
        body = b'{"id":"evt_1","type":"invoice.paid"}'
        hdr = self._sign(body, 1_750_000_000)
        ok, msg = gov.verify_stripe_webhook_signature(body, hdr, self.wh_secret, now_epoch=1_750_000_050)
        self.assertTrue(ok)
        self.assertEqual(msg, "OK")

    def test_169_stripe_webhook_tampered_body_rejected(self) -> None:
        body = b'{"id":"evt_1","amount":100}'
        hdr = self._sign(body, 1_750_000_000)
        ok, _ = gov.verify_stripe_webhook_signature(b'{"id":"evt_1","amount":999}', hdr, self.wh_secret, now_epoch=1_750_000_010)
        self.assertFalse(ok)

    def test_170_stripe_webhook_replay_expired_rejected(self) -> None:
        body = b'{"id":"evt_2"}'
        hdr = self._sign(body, 1_750_000_000)
        ok, msg = gov.verify_stripe_webhook_signature(body, hdr, self.wh_secret, now_epoch=1_750_001_000, tolerance_seconds=300)
        self.assertFalse(ok)
        self.assertIn("tolerance", msg.lower())

    def test_171_stripe_webhook_wrong_secret_rejected(self) -> None:
        body = b'{"id":"evt_3"}'
        hdr = self._sign(body, 1_750_000_000, secret="whsec_other")
        ok, _ = gov.verify_stripe_webhook_signature(body, hdr, self.wh_secret, now_epoch=1_750_000_010)
        self.assertFalse(ok)

    def test_172_stripe_webhook_malformed_header_rejected(self) -> None:
        ok, _ = gov.verify_stripe_webhook_signature(b"{}", "invalid_header", self.wh_secret, now_epoch=100)
        self.assertFalse(ok)

    def test_173_stripe_webhook_non_numeric_timestamp_rejected(self) -> None:
        ok, _ = gov.verify_stripe_webhook_signature(b"{}", "t=abc,v1=deadbeef", self.wh_secret, now_epoch=100)
        self.assertFalse(ok)

    def test_174_rate_limiter_allows_within_quota(self) -> None:
        lim = gov.TenantSlidingWindowLimiter(max_requests=3, window_seconds=60)
        for t in (100, 110, 120):
            ok, retry = lim.allow_request("tenant-a", t)
            self.assertTrue(ok)
            self.assertEqual(retry, 0)

    def test_175_rate_limiter_blocks_exceeding_quota_and_isolates_tenants(self) -> None:
        lim = gov.TenantSlidingWindowLimiter(max_requests=2, window_seconds=60)
        self.assertTrue(lim.allow_request("tenant-a", 100)[0])
        self.assertTrue(lim.allow_request("tenant-a", 105)[0])
        ok_a, retry_a = lim.allow_request("tenant-a", 110)
        self.assertFalse(ok_a)
        self.assertEqual(retry_a, 50)
        # Tenant B unaffected!
        self.assertTrue(lim.allow_request("tenant-b", 110)[0])

    def test_176_rate_limiter_resets_after_window(self) -> None:
        lim = gov.TenantSlidingWindowLimiter(max_requests=1, window_seconds=30)
        self.assertTrue(lim.allow_request("tenant-a", 100)[0])
        self.assertFalse(lim.allow_request("tenant-a", 120)[0])
        self.assertTrue(lim.allow_request("tenant-a", 131)[0])

    def test_177_rate_limiter_invalid_args_raise(self) -> None:
        with self.assertRaises(ValueError):
            gov.TenantSlidingWindowLimiter(0, 60)

    def test_178_idempotency_returns_cached_response_per_tenant(self) -> None:
        lim = gov.TenantSlidingWindowLimiter(10, 60)
        dup1, res1 = lim.execute_idempotent("tenant-a", "req-1", {"invoice_id": "inv-1"})
        dup2, res2 = lim.execute_idempotent("tenant-a", "req-1", {"invoice_id": "inv-2"})
        dup_b, res_b = lim.execute_idempotent("tenant-b", "req-1", {"invoice_id": "inv-b"})
        self.assertFalse(dup1)
        self.assertTrue(dup2)
        self.assertEqual(res1, res2)
        self.assertFalse(dup_b)
        self.assertEqual(res_b["invoice_id"], "inv-b")

    def test_179_finops_normal_baseline(self) -> None:
        r = gov.evaluate_saas_finops_governor(gov.MultiTenantFinOpsInput())
        self.assertEqual(r["circuit_state"], "NORMAL")
        self.assertAlmostEqual(r["total_usd"], 45.0)

    def test_180_finops_throttle_on_budget_85_pct(self) -> None:
        # supabase_compute=180 + vercel=20 + 600gb egress overage (350*0.09=31.5) + 10m edge overage (5*2=10) = 241.5 / 280 = 86.25%
        r = gov.evaluate_saas_finops_governor(
            gov.MultiTenantFinOpsInput(supabase_compute_usd=180, db_egress_gb=600, vercel_edge_millions=15, monthly_budget_usd=280)
        )
        self.assertEqual(r["circuit_state"], "THROTTLE")

    def test_181_finops_throttle_on_pool_85_pct(self) -> None:
        r = gov.evaluate_saas_finops_governor(
            gov.MultiTenantFinOpsInput(active_pg_connections=170, pool_max_connections=200, monthly_budget_usd=500)
        )
        self.assertEqual(r["circuit_state"], "THROTTLE")

    def test_182_finops_circuit_open_on_budget_breach(self) -> None:
        r = gov.evaluate_saas_finops_governor(
            gov.MultiTenantFinOpsInput(supabase_compute_usd=250, db_egress_gb=1500, monthly_budget_usd=300)
        )
        self.assertEqual(r["circuit_state"], "CIRCUIT_OPEN")

    def test_183_finops_circuit_open_on_pool_exhaustion(self) -> None:
        r = gov.evaluate_saas_finops_governor(
            gov.MultiTenantFinOpsInput(active_pg_connections=192, pool_max_connections=200, monthly_budget_usd=1000)
        )
        self.assertEqual(r["circuit_state"], "CIRCUIT_OPEN")

    def test_184_finops_negative_values_raise(self) -> None:
        with self.assertRaises(ValueError):
            gov.evaluate_saas_finops_governor(gov.MultiTenantFinOpsInput(db_egress_gb=-1))

    def test_185_finops_zero_budget_or_pool_raises(self) -> None:
        with self.assertRaises(ValueError):
            gov.evaluate_saas_finops_governor(gov.MultiTenantFinOpsInput(monthly_budget_usd=0))
        with self.assertRaises(ValueError):
            gov.evaluate_saas_finops_governor(gov.MultiTenantFinOpsInput(pool_max_connections=0))


class TestFinOpsAndCacheScenarios(unittest.TestCase):
    pass


def _add_finops_cache_scenarios() -> None:
    # 20 multi-tenant cache isolation tests (186-205)
    for i in range(20):
        idx = 186 + i
        def _mk_c(n=i):
            def _t(self: unittest.TestCase) -> None:
                tid = f"org-{n:03d}"
                other = f"org-{(n+1):03d}"
                k, tags = gov.build_tenant_cache_key(tid, "reports", f"r-{n}")
                ok_self, _ = gov.validate_rsc_cache_entry(
                    cache_key=k, tags=tags, expected_tenant_id=tid,
                    cache_control_header="private, no-store", contains_pii=True,
                )
                ok_other, _ = gov.validate_rsc_cache_entry(
                    cache_key=k, tags=tags, expected_tenant_id=other,
                    cache_control_header="private, no-store", contains_pii=True,
                )
                self.assertTrue(ok_self)
                self.assertFalse(ok_other)
            return _t
        setattr(TestFinOpsAndCacheScenarios, f"test_{idx:03d}_tenant_cache_isolation_{n if False else i}", _mk_c())

    # 15 Stripe webhook signature scenarios (206-220)
    for i in range(15):
        idx = 206 + i
        def _mk_w(n=i):
            def _t(self: unittest.TestCase) -> None:
                secret = f"whsec_synth_{n}"
                body = json.dumps({"evt": n, "tenant": f"t-{n}"}).encode("utf-8")
                ts = 1_750_000_000 + n * 10
                sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
                ok, _ = gov.verify_stripe_webhook_signature(body, f"t={ts},v1={sig}", secret, now_epoch=ts + 25)
                self.assertTrue(ok)
                bad, _ = gov.verify_stripe_webhook_signature(body + b" ", f"t={ts},v1={sig}", secret, now_epoch=ts + 25)
                self.assertFalse(bad)
            return _t
        setattr(TestFinOpsAndCacheScenarios, f"test_{idx:03d}_stripe_webhook_case_{i}", _mk_w())

    # 20 FinOps scaling scenarios across NORMAL / THROTTLE / CIRCUIT_OPEN (221-240)
    scenarios = [
        (25, 0, 50_000, 100, 5, 2, 20, 200, 300, "NORMAL"),
        (50, 100, 80_000, 500, 8, 4, 50, 200, 300, "NORMAL"),
        (75, 250, 100_000, 1000, 10, 5, 100, 200, 300, "NORMAL"),
        (100, 300, 110_000, 1200, 12, 6, 120, 200, 300, "NORMAL"),
        (120, 400, 120_000, 1300, 15, 8, 150, 200, 400, "NORMAL"),
        (25, 0, 10_000, 100, 5, 2, 160, 200, 300, "THROTTLE"),
        (25, 0, 10_000, 100, 5, 2, 175, 200, 300, "THROTTLE"),
        (25, 0, 10_000, 100, 5, 2, 189, 200, 300, "THROTTLE"),
        (220, 250, 100_000, 1000, 10, 5, 40, 200, 300, "THROTTLE"),
        (250, 350, 100_000, 1000, 10, 5, 40, 200, 300, "THROTTLE"),
        (25, 0, 10_000, 100, 5, 2, 190, 200, 300, "CIRCUIT_OPEN"),
        (25, 0, 10_000, 100, 5, 2, 200, 200, 300, "CIRCUIT_OPEN"),
        (300, 250, 100_000, 1000, 10, 5, 40, 200, 300, "CIRCUIT_OPEN"),
        (100, 3000, 100_000, 1000, 10, 5, 40, 200, 300, "CIRCUIT_OPEN"),
        (100, 250, 200_000, 1000, 10, 5, 40, 200, 300, "CIRCUIT_OPEN"),
        (100, 250, 100_000, 3000, 10, 5, 40, 200, 300, "CIRCUIT_OPEN"),
        (100, 250, 100_000, 1000, 150, 5, 40, 200, 300, "CIRCUIT_OPEN"),
        (100, 250, 100_000, 1000, 10, 120, 40, 200, 300, "CIRCUIT_OPEN"),
        (25, 0, 10_000, 100, 5, 2, 10, 100, 100, "NORMAL"),
        (60, 250, 100_000, 1000, 10, 5, 10, 100, 100, "THROTTLE"),
    ]
    for i, sc in enumerate(scenarios):
        idx = 221 + i
        def _mk_fin(s=sc):
            def _t(self: unittest.TestCase) -> None:
                inp = gov.MultiTenantFinOpsInput(
                    supabase_compute_usd=s[0], db_egress_gb=s[1], mau_count=s[2],
                    vercel_function_gb_hrs=s[3], vercel_edge_millions=s[4],
                    realtime_messages_millions=s[5], active_pg_connections=s[6],
                    pool_max_connections=s[7], monthly_budget_usd=s[8],
                )
                out = gov.evaluate_saas_finops_governor(inp)
                self.assertEqual(out["circuit_state"], s[9])
            return _t
        setattr(TestFinOpsAndCacheScenarios, f"test_{idx:03d}_finops_scenario_{i}", _mk_fin())


_add_finops_cache_scenarios()


if __name__ == "__main__":
    unittest.main()
