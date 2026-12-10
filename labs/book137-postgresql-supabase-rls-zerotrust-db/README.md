# PostgreSQL, Supabase RLS & Zero-Trust Database Security Playbook — Code Samples

Pure Python 3.11+ zero-dependency security audit suite implementing **60 deterministic rules** across PostgreSQL Row-Level Security (RLS), Supabase PostgREST/Storage/Realtime, zero-downtime DDL migrations, `pg_hba.conf`, `postgresql.conf`, client `.env`, and `supabase/config.toml`, with native **OASIS SARIF 2.1.0** export and deterministic CI exit codes (`0 / 1 / 2`).

Companion to **Volume 16** of *Laabe Studio Zero-Dependency Engineering Manuals*, **`LS-68`** (Lemon Squeezy), and **`tool_118`** (`https://laabe-studio.pages.dev/tools/`).

## Modules

| File | Rules | Scope |
| :--- | :--- | :--- |
| `pg_rls_auditor.py` | `PGRLS-001`–`PGRLS-020` (20) | PostgreSQL & Supabase RLS policies, `FORCE RLS`, `user_metadata` escalation, `SECURITY DEFINER`, PG15+ `security_invoker`, Storage, Realtime, InitPlan caching |
| `pg_migration_auditor.py` | `PGMIG-001`–`PGMIG-020` (20) | `lock_timeout`, `statement_timeout`, `CONCURRENTLY`, volatile defaults, `NOT VALID` constraints, CVE-2018-1058, PL/pgSQL `EXECUTE` SQLi, secrets, `VACUUM FULL`, `UNLOGGED` durable tables |
| `pg_hba_config_auditor.py` | `PGCFG-001`–`PGCFG-015` (15) | `pg_hba.conf`, `postgresql.conf`, `.env*` client `service_role` leaks, `sslmode=verify-full`, `supabase/config.toml` |
| `pg_zero_trust_gate_cli.py` | `PGCROSS-001`–`PGCROSS-005` (5) + CLI | Cross-layer risk correlation, OASIS SARIF 2.1.0, JSON/Markdown reports, CI exit codes `0 / 1 / 2` |
| `test_pg_rls_migration_suite.py` | 100 unit tests | End-to-end verification of all 60 rules, SQL lexer edge cases, SARIF 2.1.0, and CLI exit codes |

## Quick Start

Run the full zero-dependency unit test suite (without writing bytecode):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pg_rls_migration_suite.py
```

Run the unified CI gate against a repository or migration directory:

```bash
# JSON report (fail on HIGH or CRITICAL)
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_zero_trust_gate_cli.py ./supabase ./db --format json --fail-on HIGH

# OASIS SARIF 2.1.0 report for GitHub Code Scanning
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_zero_trust_gate_cli.py ./supabase ./db --format sarif -o results.sarif --fail-on HIGH

# Markdown PR summary
PYTHONDONTWRITEBYTECODE=1 python3 -B pg_zero_trust_gate_cli.py ./supabase ./db --format markdown
```

## Exit Codes

- `0` (**PASS**): Zero findings meet or exceed `--fail-on` severity.
- `1` (**FAIL**): One or more findings meet or exceed `--fail-on` severity.
- `2` (**ERROR**): Invalid CLI invocation, missing target path, or runtime error.
