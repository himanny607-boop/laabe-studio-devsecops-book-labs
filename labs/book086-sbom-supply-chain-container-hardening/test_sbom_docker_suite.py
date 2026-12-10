#!/usr/bin/env python3
"""
test_sbom_docker_suite.py — Comprehensive Zero-Dependency Unit Test Suite
for sbom_license_auditor.py and docker_hardening_linter.py.

Pure Python 3.11+ unittest. Run with:
    python3 -B -m unittest discover -s <dir> -v
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

# Ensure sibling modules are importable regardless of working directory.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import sbom_license_auditor as sbom
import docker_hardening_linter as dlint


SAMPLE_SHA256_A = "a" * 64
SAMPLE_SHA256_B = "b" * 64
SAMPLE_SHA256_C = "c" * 64


# ===========================================================================
# Part I: SBOM, PURL, Lockfile Parsing, License Policy & Drift Engine Tests
# ===========================================================================

class TestPurlAndDigests(unittest.TestCase):
    """Tests for PURL canonicalization, SRI decoding, and deterministic hashing."""

    def test_01_pypi_purl_pep503_normalization(self) -> None:
        self.assertEqual(
            sbom.build_purl("pypi", "Typing_Extensions", "4.12.2"),
            "pkg:pypi/typing-extensions@4.12.2",
        )
        self.assertEqual(
            sbom.build_purl("pypi", "zope.interface", "6.4"),
            "pkg:pypi/zope-interface@6.4",
        )

    def test_02_npm_scoped_and_unscoped_purl(self) -> None:
        self.assertEqual(
            sbom.build_purl("npm", "@types/node", "20.14.0"),
            "pkg:npm/%40types/node@20.14.0",
        )
        self.assertEqual(
            sbom.build_purl("npm", "lodash", "4.17.21"),
            "pkg:npm/lodash@4.17.21",
        )

    def test_03_cargo_purl_generation(self) -> None:
        self.assertEqual(
            sbom.build_purl("cargo", "serde_json", "1.0.120"),
            "pkg:cargo/serde_json@1.0.120",
        )

    def test_04_decode_sri_sha256_and_sha512(self) -> None:
        raw_256 = hashlib.sha256(b"payload").digest()
        raw_512 = hashlib.sha512(b"payload").digest()
        sri = (
            f"sha256-{base64.b64encode(raw_256).decode('ascii')} "
            f"sha512-{base64.b64encode(raw_512).decode('ascii')}"
        )
        h256, h512 = sbom.decode_sri_integrity(sri)
        self.assertEqual(h256, raw_256.hex())
        self.assertEqual(h512, raw_512.hex())

    def test_05_compute_file_sha256_matches_hashlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "artifact.bin"
            payload = b"zero-dependency-supply-chain" * 1000
            p.write_bytes(payload)
            self.assertEqual(
                sbom.compute_file_sha256(p), hashlib.sha256(payload).hexdigest()
            )

    def test_06_inventory_digest_is_order_independent_and_deterministic(self) -> None:
        c1 = sbom.ComponentRecord("pypi", "requests", "2.32.3", "Apache-2.0", SAMPLE_SHA256_A)
        c2 = sbom.ComponentRecord("npm", "chalk", "5.3.0", "MIT", SAMPLE_SHA256_B)
        c3 = sbom.ComponentRecord("cargo", "tokio", "1.38.0", "MIT", SAMPLE_SHA256_C)
        d1 = sbom.compute_inventory_digest([c1, c2, c3])
        d2 = sbom.compute_inventory_digest([c3, c1, c2])
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), 64)


class TestLockfileParsers(unittest.TestCase):
    """Tests for Python, Node.js, and Rust lockfile parsers."""

    def test_07_parse_requirements_txt_continuations_hashes_and_licenses(self) -> None:
        content = (
            "# Pinned production requirements\n"
            "--index-url https://pypi.org/simple\n"
            f"Flask==3.0.3 \\\n"
            f"    --hash=sha256:{SAMPLE_SHA256_A} # license: BSD-3-Clause\n"
            f"urllib3[socks]==2.2.2 --hash=sha256:{SAMPLE_SHA256_B} # license: MIT\n"
            "-r ignored-sub.txt\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(content, encoding="utf-8")
            comps = sbom.parse_requirements_txt(req)
        self.assertEqual(len(comps), 2)
        by_name = {c.name: c for c in comps}
        self.assertEqual(by_name["flask"].version, "3.0.3")
        self.assertEqual(by_name["flask"].sha256, SAMPLE_SHA256_A)
        self.assertEqual(by_name["flask"].license_expr, "BSD-3-Clause")
        self.assertEqual(by_name["urllib3"].version, "2.2.2")
        self.assertEqual(by_name["urllib3"].license_expr, "MIT")

    def test_08_parse_pyproject_toml_pep621_and_poetry(self) -> None:
        content = """
[project]
name = "demo-service"
version = "0.1.0"
dependencies = [
  "pydantic==2.8.2",
  "httpx[http2]>=0.27.0; python_version >= '3.11'",
]

[project.optional-dependencies]
dev = ["pytest==8.2.2"]

[tool.poetry.dependencies]
python = "^3.11"
uvicorn = { version = "^0.30.1" }
"""
        with tempfile.TemporaryDirectory() as tmp:
            pp = Path(tmp) / "pyproject.toml"
            pp.write_text(content, encoding="utf-8")
            comps = sbom.parse_pyproject_toml(pp)
        names = {c.name: c for c in comps}
        self.assertIn("pydantic", names)
        self.assertIn("httpx", names)
        self.assertIn("pytest", names)
        self.assertIn("uvicorn", names)
        self.assertNotIn("python", names)
        self.assertEqual(names["pytest"].scope, "dev")
        self.assertEqual(names["uvicorn"].version, "0.30.1")

    def test_09_parse_package_lock_json_v3_with_scoped_packages_and_sri(self) -> None:
        raw_512 = hashlib.sha512(b"zod-tarball").digest()
        sri = f"sha512-{base64.b64encode(raw_512).decode('ascii')}"
        lock_doc = {
            "name": "web-app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "web-app", "version": "1.0.0"},
                "node_modules/@scope/core": {
                    "version": "2.1.0",
                    "license": "MIT",
                    "integrity": sri,
                    "resolved": "https://registry.npmjs.org/@scope/core/-/core-2.1.0.tgz",
                    "dependencies": {"ms": "^2.1.3"},
                },
                "node_modules/ms": {
                    "version": "2.1.3",
                    "license": "MIT",
                    "dev": True,
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            pl = Path(tmp) / "package-lock.json"
            pl.write_text(json.dumps(lock_doc), encoding="utf-8")
            comps = sbom.parse_package_lock_json(pl)
        self.assertEqual(len(comps), 2)
        by_name = {c.name: c for c in comps}
        self.assertEqual(by_name["@scope/core"].purl, "pkg:npm/%40scope/core@2.1.0")
        self.assertEqual(by_name["@scope/core"].sha512, raw_512.hex())
        self.assertEqual(by_name["@scope/core"].dependencies, ("ms",))
        self.assertEqual(by_name["ms"].scope, "dev")

    def test_10_parse_package_lock_json_v1_recursive_fallback(self) -> None:
        lock_v1 = {
            "name": "legacy-app",
            "lockfileVersion": 1,
            "dependencies": {
                "express": {
                    "version": "4.19.2",
                    "license": "MIT",
                    "dependencies": {
                        "cookie": {"version": "0.6.0", "license": "MIT"}
                    },
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            pl = Path(tmp) / "package-lock.json"
            pl.write_text(json.dumps(lock_v1), encoding="utf-8")
            comps = sbom.parse_package_lock_json(pl)
        self.assertEqual({c.name for c in comps}, {"express", "cookie"})

    def test_11_parse_cargo_lock_v3(self) -> None:
        cargo_text = f'''
version = 3

[[package]]
name = "serde"
version = "1.0.204"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{SAMPLE_SHA256_A}"
dependencies = [
 "serde_derive 1.0.204",
]

[[package]]
name = "serde_derive"
version = "1.0.204"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{SAMPLE_SHA256_B}"
'''
        with tempfile.TemporaryDirectory() as tmp:
            cl = Path(tmp) / "Cargo.lock"
            cl.write_text(cargo_text, encoding="utf-8")
            comps = sbom.parse_cargo_lock(cl)
        self.assertEqual(len(comps), 2)
        serde = next(c for c in comps if c.name == "serde")
        self.assertEqual(serde.sha256, SAMPLE_SHA256_A)
        self.assertEqual(serde.dependencies, ("serde_derive",))

    def test_12_scan_project_lockfiles_merges_and_applies_license_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                f"requests==2.32.3 --hash=sha256:{SAMPLE_SHA256_A}\n", encoding="utf-8"
            )
            (root / "Cargo.lock").write_text(
                f'[[package]]\nname = "ring"\nversion = "0.17.8"\nchecksum = "{SAMPLE_SHA256_B}"\n',
                encoding="utf-8",
            )
            comps = sbom.scan_project_lockfiles(
                root, license_overrides={"requests": "Apache 2.0", "pkg:cargo/ring@0.17.8": "ISC"}
            )
        self.assertEqual(len(comps), 2)
        by_name = {c.name: c for c in comps}
        self.assertEqual(by_name["requests"].license_expr, "Apache-2.0")
        self.assertEqual(by_name["ring"].license_expr, "ISC")


class TestSpdxExpressionsAndLicensePolicy(unittest.TestCase):
    """Tests for SPDX normalization, boolean expression algebra, and policy gates."""

    def test_13_normalize_common_non_spdx_aliases(self) -> None:
        self.assertEqual(sbom.normalize_license_expression("Apache License 2.0"), "Apache-2.0")
        self.assertEqual(sbom.normalize_license_expression("MIT License"), "MIT")
        self.assertEqual(sbom.normalize_license_expression("GPLv3"), "GPL-3.0-only")
        self.assertEqual(sbom.normalize_license_expression("GPL-3.0+"), "GPL-3.0-or-later")
        self.assertEqual(sbom.normalize_license_expression("MIT / Apache-2.0"), "MIT OR Apache-2.0")

    def test_14_spdx_boolean_or_chooses_least_restrictive(self) -> None:
        norm, cat = sbom.evaluate_license_category("GPL-3.0-only OR MIT")
        self.assertEqual(norm, "GPL-3.0-only OR MIT")
        self.assertEqual(cat, sbom.LicenseCategory.PERMISSIVE)

    def test_15_spdx_boolean_and_enforces_most_restrictive(self) -> None:
        norm, cat = sbom.evaluate_license_category("MIT AND AGPL-3.0-only")
        self.assertEqual(norm, "MIT AND AGPL-3.0-only")
        self.assertEqual(cat, sbom.LicenseCategory.NETWORK_COPYLEFT)

    def test_16_spdx_parenthesized_precedence_and_with_exception(self) -> None:
        # (GPL-3.0-only AND MIT) => STRONG_COPYLEFT; OR Apache-2.0 => PERMISSIVE
        _, cat1 = sbom.evaluate_license_category("(GPL-3.0-only AND MIT) OR Apache-2.0")
        self.assertEqual(cat1, sbom.LicenseCategory.PERMISSIVE)
        # (MIT OR Apache-2.0) => PERMISSIVE; AND MPL-2.0 => WEAK_COPYLEFT
        _, cat2 = sbom.evaluate_license_category("(MIT OR Apache-2.0) AND MPL-2.0")
        self.assertEqual(cat2, sbom.LicenseCategory.WEAK_COPYLEFT)
        # WITH exception retains base license category
        _, cat3 = sbom.evaluate_license_category("Apache-2.0 WITH LLVM-exception")
        self.assertEqual(cat3, sbom.LicenseCategory.PERMISSIVE)

    def test_17_strict_commercial_policy_blocks_copyleft_and_unknown(self) -> None:
        comps = [
            sbom.ComponentRecord("pypi", "click", "8.1.7", "BSD-3-Clause"),
            sbom.ComponentRecord("pypi", "certifi", "2024.7.4", "MPL-2.0"),
            sbom.ComponentRecord("pypi", "gpl-lib", "1.0.0", "GPL-3.0-only"),
            sbom.ComponentRecord("npm", "mystery", "0.1.0", "NOASSERTION"),
        ]
        report = sbom.evaluate_license_policy(
            comps, sbom.LicensePolicy.preset("strict_commercial"), as_of=_dt.date(2026, 6, 1)
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.allowed_count, 1)
        self.assertEqual(report.warn_count, 1)
        self.assertEqual(report.denied_count, 2)

    def test_18_policy_exemption_active_passes_and_expired_blocks(self) -> None:
        comp = sbom.ComponentRecord("pypi", "chardet", "5.2.0", "GPL-3.0-only")
        ex = sbom.PolicyExemption(
            package="pkg:pypi/chardet",
            allowed_license="GPL-3.0-only",
            reason="Isolated offline build helper",
            approved_by="legal@example.com",
            expires_on="2026-12-31",
        )
        base = sbom.LicensePolicy.preset("strict_commercial")
        policy = sbom.LicensePolicy(
            name=base.name,
            deny_categories=base.deny_categories,
            warn_categories=base.warn_categories,
            allow_categories=base.allow_categories,
            exemptions=(ex,),
        )
        # Active before expiry
        ok_rep = sbom.evaluate_license_policy([comp], policy, as_of=_dt.date(2026, 6, 1))
        self.assertTrue(ok_rep.passed)
        self.assertEqual(ok_rep.exempt_count, 1)
        self.assertEqual(ok_rep.expired_exemptions_count, 0)

        # Expired after expiry date
        exp_rep = sbom.evaluate_license_policy([comp], policy, as_of=_dt.date(2027, 1, 2))
        self.assertFalse(exp_rep.passed)
        self.assertEqual(exp_rep.denied_count, 1)
        self.assertEqual(exp_rep.expired_exemptions_count, 1)
        self.assertTrue(exp_rep.findings[0].exemption_expired)

    def test_19_policy_from_json_and_ignore_dev_dependencies(self) -> None:
        cfg = {
            "preset": "permissive_only",
            "ignore_dev_dependencies": True,
            "exemptions": [],
        }
        policy = sbom.LicensePolicy.from_json(cfg)
        comps = [
            sbom.ComponentRecord("npm", "eslint-plugin-gpl", "1.0.0", "GPL-3.0-only", scope="dev"),
            sbom.ComponentRecord("npm", "zod", "3.23.8", "MIT", scope="required"),
        ]
        rep = sbom.evaluate_license_policy(comps, policy, as_of=_dt.date(2026, 6, 1))
        self.assertTrue(rep.passed)
        self.assertEqual(rep.allowed_count, 2)


class TestSbomGenerationAndDiff(unittest.TestCase):
    """Tests for CycloneDX 1.5, SPDX 2.3 schema generation, determinism, and drift diffing."""

    def test_20_cyclonedx_1_5_schema_and_byte_for_byte_determinism(self) -> None:
        comps_a = [
            sbom.ComponentRecord("pypi", "httpx", "0.27.0", "BSD-3-Clause", SAMPLE_SHA256_A, dependencies=("anyio",)),
            sbom.ComponentRecord("pypi", "anyio", "4.4.0", "MIT", SAMPLE_SHA256_B),
        ]
        comps_b = list(reversed(comps_a))
        doc1 = sbom.generate_cyclonedx_1_5(comps_a, "payments-api", "2.4.0")
        doc2 = sbom.generate_cyclonedx_1_5(comps_b, "payments-api", "2.4.0")

        self.assertEqual(doc1["bomFormat"], "CycloneDX")
        self.assertEqual(doc1["specVersion"], "1.5")
        self.assertTrue(doc1["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(json.dumps(doc1, sort_keys=True), json.dumps(doc2, sort_keys=True))
        # Verify dependency graph resolves anyio
        httpx_edge = next(d for d in doc1["dependencies"] if d["ref"] == "pkg:pypi/httpx@0.27.0")
        self.assertEqual(httpx_edge["dependsOn"], ["pkg:pypi/anyio@4.4.0"])

    def test_21_spdx_2_3_schema_and_relationships(self) -> None:
        comps = [
            sbom.ComponentRecord("cargo", "serde", "1.0.204", "MIT OR Apache-2.0", SAMPLE_SHA256_A, dependencies=("serde_derive",)),
            sbom.ComponentRecord("cargo", "serde_derive", "1.0.204", "MIT OR Apache-2.0", SAMPLE_SHA256_B),
        ]
        doc = sbom.generate_spdx_2_3(comps, "ledger-core", "1.2.0")
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["dataLicense"], "CC0-1.0")
        self.assertEqual(doc["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertEqual(len(doc["packages"]), 2)
        rel_types = [r["relationshipType"] for r in doc["relationships"]]
        self.assertEqual(rel_types.count("DESCRIBES"), 2)
        self.assertEqual(rel_types.count("DEPENDS_ON"), 1)

    def test_22_diff_detects_added_removed_and_version_upgrades(self) -> None:
        base = [
            sbom.ComponentRecord("pypi", "flask", "3.0.2", "BSD-3-Clause", SAMPLE_SHA256_A),
            sbom.ComponentRecord("pypi", "oldpkg", "1.0.0", "MIT", SAMPLE_SHA256_B),
        ]
        cand = [
            sbom.ComponentRecord("pypi", "flask", "3.0.3", "BSD-3-Clause", SAMPLE_SHA256_C),
            sbom.ComponentRecord("pypi", "newpkg", "0.5.0", "Apache-2.0", SAMPLE_SHA256_A),
        ]
        diff = sbom.diff_component_inventories(base, cand)
        self.assertEqual(len(diff.added), 1)
        self.assertEqual(len(diff.removed), 1)
        self.assertEqual(len(diff.version_changes), 1)
        self.assertFalse(diff.has_integrity_alert)

    def test_23_diff_triggers_critical_alert_on_same_version_hash_tampering(self) -> None:
        base = [sbom.ComponentRecord("pypi", "cryptography", "42.0.8", "Apache-2.0", SAMPLE_SHA256_A)]
        cand = [sbom.ComponentRecord("pypi", "cryptography", "42.0.8", "Apache-2.0", SAMPLE_SHA256_B)]
        diff = sbom.diff_component_inventories(base, cand)
        self.assertTrue(diff.has_integrity_alert)
        self.assertEqual(len(diff.hash_changes), 1)
        self.assertEqual(diff.hash_changes[0]["severity"], "CRITICAL")

    def test_24_diff_triggers_alert_on_silent_license_escalation(self) -> None:
        base = [sbom.ComponentRecord("npm", "kvstore", "2.0.0", "MIT", SAMPLE_SHA256_A)]
        cand = [sbom.ComponentRecord("npm", "kvstore", "2.1.0", "SSPL-1.0", SAMPLE_SHA256_B)]
        diff = sbom.diff_component_inventories(base, cand)
        self.assertTrue(diff.has_integrity_alert)
        self.assertEqual(len(diff.license_changes), 1)
        self.assertTrue(diff.license_changes[0]["risk_escalated"])

    def test_25_cyclonedx_roundtrip_load_components(self) -> None:
        orig = [
            sbom.ComponentRecord("pypi", "attrs", "23.2.0", "MIT", SAMPLE_SHA256_A),
            sbom.ComponentRecord("npm", "@org/sdk", "1.4.0", "MIT OR Apache-2.0", SAMPLE_SHA256_B),
        ]
        cdx = sbom.generate_cyclonedx_1_5(orig, "roundtrip-app", "1.0.0")
        loaded = sbom.load_components_from_cyclonedx(cdx)
        self.assertEqual(sbom.compute_inventory_digest(orig), sbom.compute_inventory_digest(loaded))

    def test_26_sbom_cli_generate_audit_and_diff_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text(
                f"safe-pkg==1.0.0 --hash=sha256:{SAMPLE_SHA256_A} # license: MIT\n"
                f"copyleft-pkg==2.0.0 --hash=sha256:{SAMPLE_SHA256_B} # license: GPL-3.0-only\n",
                encoding="utf-8",
            )
            sbom_out = root / "bom.cdx.json"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_gen = sbom.main(["generate", str(root), "--format", "cyclonedx", "-o", str(sbom_out)])
            self.assertEqual(rc_gen, sbom.EXIT_OK)
            self.assertTrue(sbom_out.is_file())

            # Audit under strict_commercial must return EXIT_POLICY_VIOLATION (2)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_audit = sbom.main(["audit", str(root), "--policy", "strict_commercial", "--json"])
            self.assertEqual(rc_audit, sbom.EXIT_POLICY_VIOLATION)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["summary"]["denied"], 1)

            # Mutate hash in second SBOM -> diff must return EXIT_DRIFT_INTEGRITY (3)
            doc2 = json.loads(sbom_out.read_text(encoding="utf-8"))
            doc2["components"][0]["hashes"][0]["content"] = SAMPLE_SHA256_C
            sbom_tampered = root / "bom_tampered.cdx.json"
            sbom_tampered.write_text(json.dumps(doc2), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_diff = sbom.main(["diff", str(sbom_out), str(sbom_tampered), "--json"])
            self.assertEqual(rc_diff, sbom.EXIT_DRIFT_INTEGRITY)


# ===========================================================================
# Part II: Dockerfile Lexer, Multi-Stage Graph, 20 Hardening Rules & SARIF
# ===========================================================================

HARDENED_MULTISTAGE_DOCKERFILE = f"""# syntax=docker/dockerfile:1.7
FROM python:3.12.7-slim-bookworm@sha256:{SAMPLE_SHA256_A} AS builder
WORKDIR /build
COPY requirements.txt /build/requirements.txt
RUN pip install --no-cache-dir --prefix=/install -r /build/requirements.txt

FROM gcr.io/distroless/python3-debian12:nonroot@sha256:{SAMPLE_SHA256_B} AS runtime
WORKDIR /app
COPY --from=builder /install /usr/local
COPY app/ /app/
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["python3", "/app/server.py"]
"""

HARDENED_DOCKERIGNORE = """
.git
.gitignore
.env
.env.*
*.pem
*.key
__pycache__/
node_modules/
"""


class TestDockerfileParserAndGraph(unittest.TestCase):
    """Tests for Dockerfile lexing, continuations, directives, and stage DAG."""

    def test_27_parse_backslash_continuations_and_embedded_comments(self) -> None:
        df = (
            "FROM alpine:3.20\n"
            "RUN apk add --no-cache \\\n"
            "    # inline comment inside continuation\n"
            "    ca-certificates \\\n"
            "    tzdata\n"
        )
        graph = dlint.parse_dockerfile(df)
        self.assertEqual(len(graph.stages), 1)
        run_inst = graph.stages[0].instructions[1]
        self.assertEqual(run_inst.opcode, "RUN")
        self.assertEqual(run_inst.start_line, 2)
        self.assertEqual(run_inst.end_line, 5)
        self.assertIn("ca-certificates", run_inst.arguments)
        self.assertIn("tzdata", run_inst.arguments)

    def test_28_parse_custom_backtick_escape_directive(self) -> None:
        df = (
            "# escape=`\n"
            "FROM mcr.microsoft.com/windows/nanoserver:ltsc2022\n"
            "RUN echo hello `\n"
            "    world\n"
        )
        graph = dlint.parse_dockerfile(df)
        self.assertEqual(graph.escape_char, "`")
        self.assertEqual(graph.stages[0].instructions[1].arguments, "echo hello world")

    def test_29_global_arg_expansion_in_from(self) -> None:
        df = (
            "ARG PY_TAG=3.12.7-slim\n"
            "FROM python:${PY_TAG} AS app\n"
        )
        graph = dlint.parse_dockerfile(df)
        self.assertEqual(graph.stages[0].base_image, "python:3.12.7-slim")

    def test_30_multistage_dependency_graph_and_orphan_detection(self) -> None:
        df = f"""
FROM golang:1.22@sha256:{SAMPLE_SHA256_A} AS builder
RUN echo build

FROM alpine:3.20@sha256:{SAMPLE_SHA256_B} AS unused_tools
RUN echo never-used

FROM scratch AS runtime
COPY --from=builder /out/app /app
ENTRYPOINT ["/app"]
"""
        graph = dlint.parse_dockerfile(df)
        self.assertTrue(graph.is_multistage)
        self.assertEqual(len(graph.stages), 3)
        self.assertEqual(graph.stages[2].depends_on_stages, ("builder",))
        self.assertEqual(graph.orphaned_stages, ("unused_tools",))


class TestDockerfileHardeningRules(unittest.TestCase):
    """Positive & negative unit tests covering all 20 rules DL001-DL020."""

    def test_31_hardened_multistage_distroless_scores_100_grade_A(self) -> None:
        rep = dlint.lint_dockerfile(
            HARDENED_MULTISTAGE_DOCKERFILE,
            target_file="Dockerfile.prod",
            dockerignore_content=HARDENED_DOCKERIGNORE,
        )
        self.assertEqual(rep.findings, ())
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertEqual(rep.estimated_reclaimable_mb, 0.0)

    def test_32_dl001_and_dl002_mutable_latest_and_missing_digest(self) -> None:
        df = "FROM python:latest\nUSER 10001\n"
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL001", ids)
        self.assertIn("DL002", ids)

    def test_33_dl002_invalid_digest_length_flagged(self) -> None:
        df = "FROM alpine:3.20@sha256:deadbeef\nUSER 10001\n"
        rep = dlint.lint_dockerfile(df)
        self.assertIn("DL002", {f.rule_id for f in rep.findings})

    def test_34_dl003_root_user_missing_and_root_switchback(self) -> None:
        df1 = f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\nCMD [\"/bin/true\"]\n"
        rep1 = dlint.lint_dockerfile(df1)
        self.assertIn("DL003", {f.rule_id for f in rep1.findings})

        df2 = f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\nUSER 10001\nUSER root\nCMD [\"/bin/true\"]\n"
        rep2 = dlint.lint_dockerfile(df2)
        dl003 = [f for f in rep2.findings if f.rule_id == "DL003"]
        self.assertEqual(len(dl003), 1)
        self.assertIn("root", dl003[0].message)

    def test_35_dl004_pipe_to_shell_rce_detection(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "RUN curl -fsSL https://example.invalid/install.sh | bash\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        self.assertIn("DL004", {f.rule_id for f in rep.findings})

    def test_36_dl005_and_dl017_apt_apk_pip_cache_and_recommends(self) -> None:
        df = (
            f"FROM python:3.12.7-slim@sha256:{SAMPLE_SHA256_A}\n"
            "RUN apt-get update && apt-get install -y curl\n"
            "RUN pip install flask==3.0.3\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL005", ids)
        self.assertIn("DL017", ids)
        self.assertGreater(rep.estimated_reclaimable_mb, 50.0)

    def test_37_dl005_passes_when_caches_are_cleaned(self) -> None:
        df = (
            f"FROM python:3.12.7-slim@sha256:{SAMPLE_SHA256_A}\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \\\n"
            "    && rm -rf /var/lib/apt/lists/*\n"
            "RUN pip install --no-cache-dir flask==3.0.3\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertNotIn("DL005", ids)
        self.assertNotIn("DL017", ids)

    def test_38_dl006_secrets_in_env_and_arg(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "ENV AWS_SECRET_ACCESS_KEY=supersecretvalue\n"
            "ARG DB_PASSWORD=hardcoded\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        dl006 = [f for f in rep.findings if f.rule_id == "DL006"]
        self.assertEqual(len(dl006), 2)

    def test_39_dl007_and_dl008_single_stage_compiler_and_heavy_base(self) -> None:
        df = (
            f"FROM ubuntu:24.04@sha256:{SAMPLE_SHA256_A}\n"
            "RUN apt-get update && apt-get install -y --no-install-recommends gcc make && rm -rf /var/lib/apt/lists/*\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL007", ids)
        self.assertIn("DL008", ids)

    def test_40_dl009_remote_add_and_plain_add(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "ADD https://example.invalid/app.tar.gz /app/\n"
            "ADD local.txt /app/local.txt\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        dl009 = [f for f in rep.findings if f.rule_id == "DL009"]
        self.assertEqual(len(dl009), 2)

    def test_41_dl010_broad_copy_dockerignore_enforcement(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "WORKDIR /app\n"
            "COPY . .\n"
            "USER 10001\n"
        )
        rep_missing = dlint.lint_dockerfile(df, dockerignore_content=None)
        self.assertIn("DL010", {f.rule_id for f in rep_missing.findings})

        rep_weak = dlint.lint_dockerfile(df, dockerignore_content="*.log\n")
        self.assertIn("DL010", {f.rule_id for f in rep_weak.findings})

        rep_strong = dlint.lint_dockerfile(df, dockerignore_content=HARDENED_DOCKERIGNORE)
        self.assertNotIn("DL010", {f.rule_id for f in rep_strong.findings})

    def test_42_dl011_consecutive_run_layer_bloat(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "RUN echo one\n"
            "RUN echo two\n"
            "RUN echo three\n"
            "RUN echo four\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        self.assertIn("DL011", {f.rule_id for f in rep.findings})

    def test_43_dl012_healthcheck_and_dl013_shell_form_cmd(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "USER 10001\n"
            "CMD python3 server.py\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL012", ids)
        self.assertIn("DL013", ids)

    def test_44_dl014_privileged_port_and_dl016_relative_workdir(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "WORKDIR app/src\n"
            "EXPOSE 80/tcp 443\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL014", ids)
        self.assertIn("DL016", ids)
        self.assertEqual(sum(1 for f in rep.findings if f.rule_id == "DL014"), 2)

    def test_45_dl015_unsafe_permissions_suid_and_sudo(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "RUN chmod 777 /tmp/work && chmod +s /usr/local/bin/helper\n"
            "RUN apk add --no-cache sudo\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        dl015 = [f for f in rep.findings if f.rule_id == "DL015"]
        self.assertEqual(len(dl015), 2)

    def test_46_dl018_sensitive_key_file_copy(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A}\n"
            "COPY id_rsa /root/.ssh/id_rsa\n"
            "COPY .env.production /app/.env\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        dl018 = [f for f in rep.findings if f.rule_id == "DL018"]
        self.assertEqual(len(dl018), 2)

    def test_47_dl019_orphaned_stage_and_dl020_disabled_tls(self) -> None:
        df = (
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_A} AS ghost\n"
            "RUN echo orphan\n"
            f"FROM alpine:3.20@sha256:{SAMPLE_SHA256_B} AS runtime\n"
            "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            "RUN curl -k https://internal.example/data\n"
            "USER 10001\n"
        )
        rep = dlint.lint_dockerfile(df)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("DL019", ids)
        self.assertEqual(sum(1 for f in rep.findings if f.rule_id == "DL020"), 2)


class TestSarifRemediationAndDockerCli(unittest.TestCase):
    """Tests for SARIF 2.1.0 schema export, remediation plans, and CLI gates."""

    def test_48_sarif_2_1_0_structure_and_location_mapping(self) -> None:
        df = "FROM ubuntu:latest\nENV API_SECRET=12345\nCMD echo hi\n"
        rep = dlint.lint_dockerfile(df, target_file="services/api/Dockerfile")
        sarif = dlint.report_to_sarif_2_1_0(rep)

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], dlint.TOOL_NAME)
        self.assertGreater(len(run["tool"]["driver"]["rules"]), 0)
        self.assertEqual(len(run["results"]), len(rep.findings))

        first_res = run["results"][0]
        loc = first_res["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "services/api/Dockerfile")
        self.assertGreaterEqual(loc["region"]["startLine"], 1)

    def test_49_remediation_plan_is_severity_prioritized_and_deduplicated(self) -> None:
        df = (
            "FROM ubuntu:latest\n"
            "ENV DB_PASSWORD=abc\n"
            "ENV API_TOKEN=xyz\n"
            "RUN echo a\nRUN echo b\nRUN echo c\n"
        )
        rep = dlint.lint_dockerfile(df)
        plan = dlint.generate_remediation_plan(rep)
        self.assertTrue(plan[0].startswith("[CRITICAL]"))
        # DL006 occurred twice in findings, must be deduplicated in remediation plan
        dl006_steps = [s for s in plan if "DL006" in s]
        self.assertEqual(len(dl006_steps), 1)

    def test_50_docker_linter_cli_end_to_end_pass_fail_and_sarif_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good_df = root / "Dockerfile.good"
            good_df.write_text(HARDENED_MULTISTAGE_DOCKERFILE, encoding="utf-8")
            (root / ".dockerignore").write_text(HARDENED_DOCKERIGNORE, encoding="utf-8")

            sarif_path = root / "report.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_pass = dlint.main([
                    str(good_df),
                    "--min-score", "95",
                    "--fail-on", "low",
                    "--sarif", str(sarif_path),
                    "--json",
                ])
            self.assertEqual(rc_pass, dlint.EXIT_OK)
            self.assertTrue(sarif_path.is_file())
            self.assertEqual(json.loads(buf.getvalue())["score"], 100)

            bad_df = root / "Dockerfile.bad"
            bad_df.write_text("FROM python:latest\nENV SECRET_TOKEN=leak\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = dlint.main([str(bad_df), "--fail-on", "critical", "--fix-hints"])
            self.assertEqual(rc_fail, dlint.EXIT_LINT_FAILED)
            self.assertIn("Remediation Plan:", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
