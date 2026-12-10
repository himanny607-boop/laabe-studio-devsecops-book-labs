#!/usr/bin/env python3
"""
Pillar III: Firebase Firestore Rules, Cloud Storage Rules, Auth & App Check Auditor
===================================================================================
Zero-dependency Python 3.11+ deterministic static auditor for Firebase Security
Rules (firestore.rules, storage.rules), Realtime Database rules (database.rules.json),
firebase.json hosting headers, Cloud Functions (onCall / onRequest), and Admin SDK
credential hygiene.

Aligned with:
  - LS-135: Supabase PostgreSQL RLS & Firebase Firestore/Storage Multi-Tenant Security Guard Pro
  - tool_295: AutoFactory Supabase PostgreSQL RLS & Firebase Rules Multi-Tenant Isolation Auditor

Rules Covered: FBX-001 .. FBX-015 (15 deterministic OASIS SARIF 2.1.0 rules)
Runtime Contract: Pure Python 3 standard library only, zero bytecode (.pyc = 0).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from stripe_pci_webhook_auditor import Finding, RuleSpec, SEVERITY_ORDER

# ---------------------------------------------------------------------------
# Pillar III Rule Catalog (FBX-001 .. FBX-015)
# ---------------------------------------------------------------------------

FIREBASE_RULES: Dict[str, RuleSpec] = {
    "FBX-001": RuleSpec(
        rule_id="FBX-001",
        pillar="firebase",
        severity="CRITICAL",
        title="Wildcard Open Firestore/Storage Rule (if true) or Far-Future Test-Mode Expiry",
        description=(
            "Security rules allow unauthenticated read or write via `if true;` or leave "
            "Firebase test-mode time-based open rules (`request.time < timestamp.date(...)`) "
            "in place, exposing the entire database or bucket publicly."
        ),
        remediation=(
            "Replace `if true` and test-mode timestamp rules with default-deny (`if false`) "
            "and explicit authenticated tenant/owner predicates."
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023 / API5:2023",
            "SOC2": "CC6.1 / CC6.3",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-002": RuleSpec(
        rule_id="FBX-002",
        pillar="firebase",
        severity="CRITICAL",
        title="Broken Multi-Tenant Isolation (allow ... if request.auth != null Without Tenant/Owner Check)",
        description=(
            "A Firestore or Storage rule authorizes any signed-in user (`request.auth != null`) "
            "without checking tenant membership (`request.auth.token.tenantId`) or document "
            "ownership (`request.auth.uid`), allowing any user to read or modify other tenants' data."
        ),
        remediation=(
            "Bind every tenant collection rule to `request.auth.token.tenantId == tenantId` "
            "or `resource.data.tenantId == request.auth.token.tenantId` and `request.auth.uid`."
        ),
        cwe="CWE-639",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1 / Req 7.2.2",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-003": RuleSpec(
        rule_id="FBX-003",
        pillar="firebase",
        severity="HIGH",
        title="Unscoped Firestore list / Collection Read Enabling Full Multi-Tenant Dump",
        description=(
            "A Firestore rule grants `allow list` or broad `allow read` on a sensitive collection "
            "without scoping queries to the caller's tenant/uid or bounding `request.query.limit`, "
            "allowing mass collection enumeration."
        ),
        remediation=(
            "Split `read` into `get` and `list`, require tenant/owner matching on `resource.data`, "
            "and cap `request.query.limit <= 100` on list operations."
        ),
        cwe="CWE-200",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023 / API4:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-004": RuleSpec(
        rule_id="FBX-004",
        pillar="firebase",
        severity="CRITICAL",
        title="Missing request.resource.data Field Immutability / Allowlist (Client Privilege Escalation)",
        description=(
            "A Firestore create/update rule on user, billing, organization, or subscription "
            "documents does not restrict `request.resource.data` keys (`affectedKeys().hasOnly(...)` "
            "or `!affectedKeys().hasAny(['role', 'subscriptionTier', 'stripeCustomerId'])`), "
            "allowing clients to self-escalate to admin or enterprise tier."
        ),
        remediation=(
            "Enforce explicit field allowlists (`request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])`) "
            "and forbid client writes to `role`, `tenantId`, `subscriptionTier`, `credits`, and `stripeCustomerId`."
        ),
        cwe="CWE-915",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 7.2.2",
            "OWASP-API": "API3:2023 / API5:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-005": RuleSpec(
        rule_id="FBX-005",
        pillar="firebase",
        severity="HIGH",
        title="Missing request.auth.token.email_verified == true on Sensitive Account/Billing Rules",
        description=(
            "Sensitive billing, organization admin, or payment-profile Firestore/Storage rules "
            "permit writes without checking `request.auth.token.email_verified == true`, enabling "
            "unverified-email account spoofing or abuse."
        ),
        remediation=(
            "Require `request.auth.token.email_verified == true` inside helper functions guarding "
            "sensitive billing, tenant administration, and PII mutations."
        ),
        cwe="CWE-287",
        compliance={
            "PCI-DSS-4.0": "Req 8.2",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-006": RuleSpec(
        rule_id="FBX-006",
        pillar="firebase",
        severity="HIGH",
        title="Cloud Storage Rule Missing File Size Cap or MIME contentType Validation (DoS / Stored XSS)",
        description=(
            "Firebase Cloud Storage write/create rule omits `request.resource.size < ...` "
            "or `request.resource.contentType.matches(...)` checks, permitting gigabyte upload "
            "billing DoS or Stored XSS via `text/html` / `image/svg+xml` uploads."
        ),
        remediation=(
            "Enforce explicit `request.resource.size < 10 * 1024 * 1024` and strict MIME allowlists "
            "such as `request.resource.contentType.matches('image/(png|jpeg|webp)|application/pdf')`."
        ),
        cwe="CWE-434",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API4:2023 / API8:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-007": RuleSpec(
        rule_id="FBX-007",
        pillar="firebase",
        severity="MEDIUM",
        title="Missing rules_version = '2'; Header in Firestore or Cloud Storage Rules",
        description=(
            "Security rules file omits `rules_version = '2';` (or specifies legacy `'1'`), "
            "falling back to deprecated v1 recursive wildcard and collection-group matching semantics."
        ),
        remediation=(
            "Declare `rules_version = '2';` at line 1 of every `firestore.rules` and `storage.rules` file."
        ),
        cwe="CWE-693",
        compliance={
            "PCI-DSS-4.0": "Req 6.4.1",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-008": RuleSpec(
        rule_id="FBX-008",
        pillar="firebase",
        severity="CRITICAL",
        title="Exposed Firebase Admin SDK Service-Account Private Key in Repository or Client Bundle",
        description=(
            "A Firebase Admin SDK service-account JSON (`private_key`, `-----BEGIN PRIVATE KEY-----`, "
            "`firebase-adminsdk-*.iam.gserviceaccount.com`) is committed to source control or bundled "
            "in frontend code, granting full unrestricted project-wide Admin bypass."
        ),
        remediation=(
            "Revoke the leaked GCP service account key immediately, remove it from git history, "
            "and use Workload Identity / Application Default Credentials in server environments."
        ),
        cwe="CWE-798",
        compliance={
            "PCI-DSS-4.0": "Req 3.5.1 / Req 8.6.2",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-009": RuleSpec(
        rule_id="FBX-009",
        pillar="firebase",
        severity="HIGH",
        title="Firebase Callable Cloud Function Missing App Check Enforcement (enforceAppCheck: true)",
        description=(
            "A Firebase callable Cloud Function (`onCall` / `https.onCall`) does not enable "
            "`enforceAppCheck: true` (or explicitly sets `enforceAppCheck: false`), exposing "
            "backend billing and quota endpoints to automated abuse from unverified clients."
        ),
        remediation=(
            "Set `{ enforceAppCheck: true, consumeAppCheckToken: true }` in `onCall(opts, handler)` "
            "for sensitive payment, entitlement, and account Cloud Functions."
        ),
        cwe="CWE-345",
        compliance={
            "PCI-DSS-4.0": "Req 6.4.1",
            "OWASP-API": "API2:2023 / API6:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-010": RuleSpec(
        rule_id="FBX-010",
        pillar="firebase",
        severity="CRITICAL",
        title="Insecure Firebase Realtime Database Rule (.read: true / .write: true / Unscoped auth)",
        description=(
            "Firebase Realtime Database `database.rules.json` configures `\".read\": true`, "
            "`\".write\": true`, or `\"auth != null\"` without `$uid` / `auth.token.tenantId` "
            "isolation, permitting unauthorized reads or destructive overwrites."
        ),
        remediation=(
            "Lock root `.read`/`.write` to `false` and enforce `auth != null && auth.token.tenantId === $tenantId` "
            "on every tenant subtree with `.validate` schema rules."
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-011": RuleSpec(
        rule_id="FBX-011",
        pillar="firebase",
        severity="HIGH",
        title="Recursive Wildcard Rule ({document=**} / {allPaths=**}) Shadowing Narrower Rules",
        description=(
            "A top-level recursive wildcard block (`match /{document=**}` or `match /{allPaths=**}`) "
            "grants permissive `allow` access. Because Firebase evaluates overlapping rules with "
            "logical OR, a permissive wildcard silently overrides stricter nested collection rules."
        ),
        remediation=(
            "Restrict `match /{document=**}` strictly to `allow read, write: if false;` as a "
            "default-deny floor and grant explicit permissions only on concrete subpaths."
        ),
        cwe="CWE-863",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API5:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-012": RuleSpec(
        rule_id="FBX-012",
        pillar="firebase",
        severity="HIGH",
        title="Unverified Custom Claims Mutation or Unauthenticated HTTP Cloud Function (onRequest)",
        description=(
            "A Firebase HTTP Cloud Function (`onRequest`) mutates custom claims "
            "(`setCustomUserClaims`) or billing entitlements without verifying the caller's "
            "ID token via `verifyIdToken()` and validating caller admin authorization."
        ),
        remediation=(
            "Verify `Authorization: Bearer <token>` with `admin.auth().verifyIdToken(token, true)` "
            "(checking revocation) and confirm caller admin/system role before calling `setCustomUserClaims()`."
        ),
        cwe="CWE-306",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.2 / Req 8.2",
            "OWASP-API": "API2:2023 / API5:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-013": RuleSpec(
        rule_id="FBX-013",
        pillar="firebase",
        severity="MEDIUM",
        title="Cloud Storage Path Missing Tenant/Owner Namespace Binding",
        description=(
            "Firebase Cloud Storage rules match a broad or flat path (e.g., `/uploads/{fileName}`) "
            "without binding a `{tenantId}` or `{userId}` path segment to `request.auth.token.tenantId` "
            "or `request.auth.uid`."
        ),
        remediation=(
            "Partition private storage objects under `/tenants/{tenantId}/{userId}/{fileName}` "
            "and verify `request.auth.token.tenantId == tenantId` in `storage.rules`."
        ),
        cwe="CWE-639",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-014": RuleSpec(
        rule_id="FBX-014",
        pillar="firebase",
        severity="MEDIUM",
        title="Missing Immutability Guard on Audit Logs, Invoices, or Billing Events Collection",
        description=(
            "A Firestore match block for `audit_logs`, `billing_events`, `invoices`, or `ledger` "
            "allows client `write`, `update`, or `delete`, permitting attackers to erase forensic "
            "trails or tamper with historical billing records."
        ),
        remediation=(
            "Enforce `allow create, update, delete: if false;` on client rules for audit/billing "
            "ledgers and write records exclusively from server-side Admin SDK / verified Stripe webhooks."
        ),
        cwe="CWE-778",
        compliance={
            "PCI-DSS-4.0": "Req 10.3.2 / Req 10.3.4",
            "OWASP-API": "API10:2023",
            "SOC2": "CC7.2",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "FBX-015": RuleSpec(
        rule_id="FBX-015",
        pillar="firebase",
        severity="MEDIUM",
        title="Firebase Hosting Configuration Missing Security Headers (CSP / HSTS / X-Content-Type-Options)",
        description=(
            "`firebase.json` hosting configuration omits critical browser security headers "
            "(`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`) "
            "or exposes wildcard CORS headers, weakening PCI-DSS 4.0 payment frontend defense."
        ),
        remediation=(
            "Configure `hosting.headers` in `firebase.json` with strict `Content-Security-Policy`, "
            "`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`, and "
            "`X-Content-Type-Options: nosniff`."
        ),
        cwe="CWE-693",
        compliance={
            "PCI-DSS-4.0": "Req 6.4.3 / Req 11.6.1",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SUPPORTED_FIREBASE_EXTENSIONS = {
    ".rules",
    ".json",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".py",
    ".env",
    ".yaml",
    ".yml",
}

SENSITIVE_COLLECTION_RE = re.compile(
    r"(users?|profiles?|tenants?|orgs?|organizations?|billing|subscriptions?|invoices?|payments?|accounts?|orders?|customers?|wallets?|credits?)",
    re.IGNORECASE,
)

IMMUTABLE_AUDIT_COLLECTION_RE = re.compile(
    r"(audit_logs?|billing_events?|stripe_events?|invoices?|payment_ledger|ledger)",
    re.IGNORECASE,
)

TENANT_OR_OWNER_CHECK_RE = re.compile(
    r"(tenantId|orgId|organizationId|request\.auth\.uid|isTenantMember|isOwner|hasTenantAccess|"
    r"resource\.data\.(?:ownerId|userId|uid|tenantId|orgId)|"
    r"request\.auth\.token\.(?:tenantId|orgId|admin|role)|"
    r"get\(/databases/\$\(database\)/documents/)",
    re.IGNORECASE,
)


def _make_fbx_finding(rule_id: str, file_path: str, line: int, message: str, snippet: str = "") -> Finding:
    spec = FIREBASE_RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=spec.severity,
        file_path=file_path,
        line=max(1, line),
        message=message,
        snippet=snippet.strip()[:180],
        pillar="firebase",
        cwe=spec.cwe,
        remediation=spec.remediation,
    )


def _line_no(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _get_line(lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _strip_c_comments(text: str) -> str:
    def _preserve(m: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))

    text = re.sub(r"/\*[\s\S]*?\*/", _preserve, text)
    text = re.sub(r"//[^\n]*", _preserve, text)
    return text


def _extract_match_blocks(clean: str) -> List[Tuple[str, int, str]]:
    """
    Extract (match_path, start_line, block_body) for every `match /... { ... }`
    in a Firestore or Storage rules file using balanced brace scanning.
    """
    blocks: List[Tuple[str, int, str]] = []
    for m in re.finditer(r"\bmatch\s+([^\s]+)\s*\{", clean):
        path_expr = m.group(1).strip()
        start_line = _line_no(clean, m.start())
        brace_start = m.end() - 1
        depth = 0
        end_idx = len(clean)
        for i in range(brace_start, len(clean)):
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
        body = clean[brace_start + 1 : end_idx]
        blocks.append((path_expr, start_line, body))
    return blocks


def _direct_allow_statements(block_body: str) -> List[Tuple[str, str, int]]:
    """
    Extract direct `allow <ops>: if <cond>;` statements in block_body (ignoring nested match blocks).
    Returns list of (ops_str, condition_str, relative_line_offset).
    """
    # Blank out nested match blocks while preserving newlines
    chars = list(block_body)
    i = 0
    while i < len(chars):
        m = re.match(r"\bmatch\s+[^\s]+\s*\{", "".join(chars[i : i + 160]))
        if m:
            depth = 0
            j = i + m.end() - 1
            while j < len(chars):
                if chars[j] == "{":
                    depth += 1
                elif chars[j] == "}":
                    depth -= 1
                    if depth == 0:
                        for k in range(i, j + 1):
                            if chars[k] != "\n":
                                chars[k] = " "
                        i = j
                        break
                j += 1
        i += 1
    flat = "".join(chars)

    results: List[Tuple[str, str, int]] = []
    for m in re.finditer(r"\ballow\s+([^:;]+?)\s*:\s*if\s+([^;]+);", flat, re.IGNORECASE):
        ops = m.group(1).strip().lower()
        cond = m.group(2).strip()
        rel_line = flat[: m.start()].count("\n")
        results.append((ops, cond, rel_line))
    return results


# ---------------------------------------------------------------------------
# Firestore & Cloud Storage .rules Auditor
# ---------------------------------------------------------------------------


def _audit_firebase_rules_file(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    clean = _strip_c_comments(content)

    is_storage = bool(re.search(r"service\s+firebase\.storage\b", clean, re.I)) or "storage" in Path(file_path).name.lower()
    is_firestore = bool(re.search(r"service\s+cloud\.firestore\b", clean, re.I)) or not is_storage

    # FBX-007: rules_version = '2'; header
    m_ver = re.search(r"""rules_version\s*=\s*['"](\d+)['"]\s*;""", clean)
    if not m_ver or m_ver.group(1) != "2":
        findings.append(
            _make_fbx_finding(
                "FBX-007",
                file_path,
                1,
                "Firebase security rules file missing `rules_version = '2';` declaration.",
                _get_line(lines, 1),
            )
        )

    # Collect helper function bodies so checks inside helper functions are recognized
    helper_text = ""
    for fm in re.finditer(r"\bfunction\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*\{[^}]*\}", clean):
        helper_text += "\n" + fm.group(0)

    blocks = _extract_match_blocks(clean)
    for path_expr, block_line, block_body in blocks:
        # Ignore outer container matches (/databases/{database}/documents or /b/{bucket}/o)
        if path_expr in ("/databases/{database}/documents", "/b/{bucket}/o"):
            continue

        is_recursive_wildcard = "{document=**}" in path_expr or "{allPaths=**}" in path_expr
        direct_allows = _direct_allow_statements(block_body)

        for ops, cond, rel_line in direct_allows:
            ln = block_line + rel_line
            cond_compact = re.sub(r"\s+", " ", cond).strip()
            cond_lower = cond_compact.lower()
            op_tokens = {tok.strip() for tok in ops.split(",") if tok.strip()}
            is_deny_only = cond_lower == "false"

            if is_deny_only:
                continue

            # FBX-011: Recursive wildcard rule granting any non-false permission
            if is_recursive_wildcard:
                findings.append(
                    _make_fbx_finding(
                        "FBX-011",
                        file_path,
                        ln,
                        f"Recursive wildcard '{path_expr}' grants '{ops}' (shadows stricter nested rules via OR precedence).",
                        _get_line(lines, ln),
                    )
                )

            # FBX-001: Wildcard `if true` or test-mode `request.time < timestamp.date(...)`
            if cond_lower == "true" or re.search(r"request\.time\s*<\s*timestamp\.date\s*\(", cond_lower):
                if not re.search(r"/(public_catalog|public_assets|health|announcements)\b", path_expr, re.I):
                    findings.append(
                        _make_fbx_finding(
                            "FBX-001",
                            file_path,
                            ln,
                            f"Open Firebase rule on '{path_expr}' (`allow {ops}: if {cond_compact};`) exposes data publicly.",
                            _get_line(lines, ln),
                        )
                    )
                continue

            # FBX-002: `request.auth != null` without tenant/owner check
            effective_context = cond + "\n" + helper_text
            if re.fullmatch(r"request\.auth\s*!=\s*null", cond_compact):
                findings.append(
                    _make_fbx_finding(
                        "FBX-002",
                        file_path,
                        ln,
                        f"Broken multi-tenant isolation on '{path_expr}': `if request.auth != null` lacks tenantId/uid check.",
                        _get_line(lines, ln),
                    )
                )
            elif "request.auth != null" in cond_compact and not TENANT_OR_OWNER_CHECK_RE.search(effective_context):
                findings.append(
                    _make_fbx_finding(
                        "FBX-002",
                        file_path,
                        ln,
                        f"Rule on '{path_expr}' checks authentication without verifying tenant or resource ownership.",
                        _get_line(lines, ln),
                    )
                )

            # Firestore-specific rules (FBX-003, FBX-004, FBX-005, FBX-014)
            if is_firestore:
                # FBX-014: Audit/billing/invoice collections must be immutable from client SDKs
                if IMMUTABLE_AUDIT_COLLECTION_RE.search(path_expr) and op_tokens.intersection(
                    {"write", "create", "update", "delete"}
                ):
                    findings.append(
                        _make_fbx_finding(
                            "FBX-014",
                            file_path,
                            ln,
                            f"Immutable ledger/audit collection '{path_expr}' permits client '{ops}'; enforce `if false;`.",
                            _get_line(lines, ln),
                        )
                    )

                # FBX-003: Unscoped `list` or broad `read` on sensitive collection
                if op_tokens.intersection({"list", "read"}) and SENSITIVE_COLLECTION_RE.search(path_expr):
                    has_query_limit = "request.query.limit" in cond_lower or "request.query.limit" in helper_text.lower()
                    has_resource_tenant = bool(
                        re.search(
                            r"(resource\.data\.(?:tenantId|orgId|ownerId|userId|uid)|\{tenantId\}|\{orgId\}|\{userId\}|\{uid\})",
                            path_expr + " " + effective_context,
                            re.I,
                        )
                    )
                    if "list" in op_tokens and not (has_query_limit and has_resource_tenant):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-003",
                                file_path,
                                ln,
                                f"Unscoped Firestore `list` rule on '{path_expr}' lacks tenant resource scoping and request.query.limit cap.",
                                _get_line(lines, ln),
                            )
                        )
                    elif "read" in op_tokens and not has_resource_tenant and not re.fullmatch(r"request\.auth\s*!=\s*null", cond_compact):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-003",
                                file_path,
                                ln,
                                f"Broad `read` (get+list) on '{path_expr}' allows collection enumeration without tenant scoping.",
                                _get_line(lines, ln),
                            )
                        )

                # FBX-004: Missing field immutability / allowlist on sensitive user/billing/org writes
                if op_tokens.intersection({"write", "create", "update"}) and SENSITIVE_COLLECTION_RE.search(path_expr):
                    has_field_guard = bool(
                        re.search(
                            r"(affectedKeys|request\.resource\.data\.keys\(\)|hasOnly|hasAny\s*\(|"
                            r"request\.resource\.data\.role\s*==\s*resource\.data\.role|"
                            r"request\.resource\.data\.subscriptionTier\s*==\s*resource\.data\.subscriptionTier|"
                            r"validUserUpdate|validProfileFields|immutableBillingFields)",
                            effective_context,
                            re.I,
                        )
                    )
                    if not has_field_guard and not IMMUTABLE_AUDIT_COLLECTION_RE.search(path_expr):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-004",
                                file_path,
                                ln,
                                f"Write/update rule on '{path_expr}' lacks request.resource.data field allowlist/immutability check.",
                                _get_line(lines, ln),
                            )
                        )

                # FBX-005: Missing email_verified on billing/org/subscription/account mutations
                if op_tokens.intersection({"write", "create", "update", "delete"}) and re.search(
                    r"(billing|subscriptions?|orgs?|organizations?|tenants?|payments?|accounts?)",
                    path_expr,
                    re.I,
                ):
                    if "email_verified" not in effective_context.lower() and not IMMUTABLE_AUDIT_COLLECTION_RE.search(path_expr):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-005",
                                file_path,
                                ln,
                                f"Sensitive rule on '{path_expr}' omits `request.auth.token.email_verified == true` check.",
                                _get_line(lines, ln),
                            )
                        )

            # Cloud Storage-specific rules (FBX-006, FBX-013)
            if is_storage:
                if op_tokens.intersection({"write", "create", "update"}):
                    has_size_cap = "request.resource.size" in effective_context
                    has_mime_check = "request.resource.contentType" in effective_context
                    if not (has_size_cap and has_mime_check):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-006",
                                file_path,
                                ln,
                                f"Cloud Storage write rule on '{path_expr}' missing request.resource.size cap and/or contentType allowlist.",
                                _get_line(lines, ln),
                            )
                        )
                # FBX-013: Tenant/owner storage path binding
                if not is_recursive_wildcard and not re.search(
                    r"\{(tenantId|orgId|userId|uid)\}", path_expr, re.I
                ):
                    if not re.search(r"/(public_assets|static)\b", path_expr, re.I):
                        findings.append(
                            _make_fbx_finding(
                                "FBX-013",
                                file_path,
                                ln,
                                f"Cloud Storage path '{path_expr}' lacks tenant/owner path parameter ({{tenantId}}/{{userId}}).",
                                _get_line(lines, ln),
                            )
                        )

    return findings


# ---------------------------------------------------------------------------
# JSON Auditors: Realtime Database, Admin SDK Keys, firebase.json Hosting
# ---------------------------------------------------------------------------


def _walk_rtdb_rules(node: Any, path: str, file_path: str, findings: List[Finding]) -> None:
    if not isinstance(node, dict):
        return
    for key in (".read", ".write"):
        if key in node:
            val = node[key]
            if val is True or (isinstance(val, str) and val.strip().lower() == "true"):
                findings.append(
                    _make_fbx_finding(
                        "FBX-010",
                        file_path,
                        1,
                        f"Realtime Database rule at '{path or '/'}' sets '{key}': true (publicly open).",
                        f'"{key}": true',
                    )
                )
            elif isinstance(val, str):
                compact = re.sub(r"\s+", " ", val).strip()
                if re.fullmatch(r"auth\s*!=\s*null", compact):
                    findings.append(
                        _make_fbx_finding(
                            "FBX-010",
                            file_path,
                            1,
                            f"Realtime Database rule at '{path or '/'}' sets '{key}': 'auth != null' without $uid/tenantId check.",
                            f'"{key}": "{compact}"',
                        )
                    )
    for k, v in node.items():
        if not k.startswith(".") and isinstance(v, dict):
            _walk_rtdb_rules(v, f"{path}/{k}", file_path, findings)


def _audit_json_file(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    fname = Path(file_path).name.lower()

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, dict):
        return findings

    # FBX-008: Firebase Admin SDK service-account private key JSON
    if data.get("type") == "service_account" and (
        "private_key" in data or "private_key_id" in data
    ):
        if "gserviceaccount.com" in str(data.get("client_email", "")).lower() or "BEGIN PRIVATE KEY" in str(
            data.get("private_key", "")
        ):
            findings.append(
                _make_fbx_finding(
                    "FBX-008",
                    file_path,
                    1,
                    "Firebase/GCP Admin SDK service-account private key JSON committed to repository.",
                    f'"client_email": "{data.get("client_email", "")}"',
                )
            )

    # FBX-010: Realtime Database rules JSON
    if "rules" in data and isinstance(data["rules"], dict) and (
        "database" in fname or "rtdb" in fname or any(k in data["rules"] for k in (".read", ".write")) or any(
            isinstance(v, dict) and (".read" in v or ".write" in v) for v in data["rules"].values()
        )
    ):
        _walk_rtdb_rules(data["rules"], "", file_path, findings)

    # FBX-015: firebase.json hosting security headers
    if "hosting" in data:
        hosting_cfgs = data["hosting"] if isinstance(data["hosting"], list) else [data["hosting"]]
        for hcfg in hosting_cfgs:
            if not isinstance(hcfg, dict):
                continue
            headers_blocks = hcfg.get("headers", [])
            found_headers: Set[str] = set()
            has_wildcard_cors = False
            for hb in headers_blocks:
                if not isinstance(hb, dict):
                    continue
                for h in hb.get("headers", []):
                    if isinstance(h, dict):
                        k = str(h.get("key", "")).strip().lower()
                        v = str(h.get("value", "")).strip()
                        found_headers.add(k)
                        if k == "access-control-allow-origin" and v == "*":
                            has_wildcard_cors = True
            required = {"content-security-policy", "strict-transport-security", "x-content-type-options"}
            missing = sorted(required - found_headers)
            if missing or has_wildcard_cors:
                detail = f"missing headers {missing}" if missing else "wildcard Access-Control-Allow-Origin: *"
                findings.append(
                    _make_fbx_finding(
                        "FBX-015",
                        file_path,
                        1,
                        f"Firebase Hosting config weakens frontend security ({detail}).",
                        "hosting.headers",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Cloud Functions & Code Auditor (FBX-008, FBX-009, FBX-012)
# ---------------------------------------------------------------------------


def _audit_code_file(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()

    # FBX-008: Embedded Admin SDK private key literal or firebase-adminsdk credential
    if re.search(r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----", content) and re.search(
        r"(firebase|gserviceaccount|admin\.credential|cert\()", content, re.I
    ):
        m_pk = re.search(r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----", content)
        ln = _line_no(content, m_pk.start()) if m_pk else 1
        findings.append(
            _make_fbx_finding(
                "FBX-008",
                file_path,
                ln,
                "Hardcoded Firebase Admin SDK PEM private key found in source code.",
                _get_line(lines, ln),
            )
        )

    # FBX-009: Callable Cloud Functions (onCall) missing enforceAppCheck: true
    for m in re.finditer(r"\b(?:https\.)?onCall\s*\(", content):
        ln = _line_no(content, m.start())
        window = content[m.start() : min(len(content), m.start() + 360)]
        if re.search(r"enforceAppCheck\s*:\s*false\b", window):
            findings.append(
                _make_fbx_finding(
                    "FBX-009",
                    file_path,
                    ln,
                    "Firebase callable Cloud Function explicitly sets enforceAppCheck: false.",
                    _get_line(lines, ln),
                )
            )
        elif "enforceAppCheck" not in window and "app == undefined" not in content[m.start() : min(len(content), m.start() + 600)] and "!context.app" not in content[m.start() : min(len(content), m.start() + 600)]:
            findings.append(
                _make_fbx_finding(
                    "FBX-009",
                    file_path,
                    ln,
                    "Firebase callable Cloud Function onCall() omits enforceAppCheck: true.",
                    _get_line(lines, ln),
                )
            )

    # FBX-012: setCustomUserClaims or HTTP onRequest billing mutation without verifyIdToken()
    if "setCustomUserClaims" in content:
        has_token_verify = bool(
            re.search(r"(verifyIdToken|request\.auth|context\.auth|verify_stripe_webhook_signature|constructEvent)", content)
        )
        has_admin_check = bool(
            re.search(r"(decoded\.admin|caller\.admin|token\.role\s*===?\s*['\"]admin['\"]|isSuperAdmin|stripe\.webhooks)", content, re.I)
        )
        if not (has_token_verify and has_admin_check):
            m_sc = re.search(r"setCustomUserClaims", content)
            ln = _line_no(content, m_sc.start()) if m_sc else 1
            findings.append(
                _make_fbx_finding(
                    "FBX-012",
                    file_path,
                    ln,
                    "setCustomUserClaims() invoked without verifyIdToken() and caller admin/webhook authorization.",
                    _get_line(lines, ln),
                )
            )

    for m in re.finditer(r"\b(?:https\.)?onRequest\s*\(", content):
        window = content[m.start() : min(len(content), m.start() + 900)]
        if re.search(r"(setCustomUserClaims|subscriptionTier|grantEntitlement|role\s*:\s*['\"]admin)", window):
            if not re.search(r"(verifyIdToken|constructEvent|verify_stripe_webhook_signature)", window):
                ln = _line_no(content, m.start())
                findings.append(
                    _make_fbx_finding(
                        "FBX-012",
                        file_path,
                        ln,
                        "HTTP Cloud Function onRequest() mutates privileges/billing without verifyIdToken() or webhook HMAC.",
                        _get_line(lines, ln),
                    )
                )

    return findings


def audit_firebase_content(content: str, file_path: str) -> List[Finding]:
    """Audit a single file's content against FBX-001..FBX-015."""
    ext = Path(file_path).suffix.lower()
    raw_findings: List[Finding] = []

    if ext == ".rules":
        raw_findings.extend(_audit_firebase_rules_file(content, file_path))
    elif ext == ".json":
        raw_findings.extend(_audit_json_file(content, file_path))
    else:
        raw_findings.extend(_audit_code_file(content, file_path))

    deduped: List[Finding] = []
    seen: Set[Tuple[str, int]] = set()
    for f in raw_findings:
        key = (f.rule_id, f.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def _iter_firebase_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
        )
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in SUPPORTED_FIREBASE_EXTENSIONS or fname.startswith(".env"):
                yield fpath


def audit_firebase_target(target_path: str | Path) -> List[Finding]:
    """Recursively audit a file or directory against FBX-001..FBX-015."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Audit target does not exist: {target}")

    all_findings: List[Finding] = []
    for fpath in _iter_firebase_files(target):
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(audit_firebase_content(content, str(fpath)))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return all_findings


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: Firebase Firestore/Storage Rules & BaaS Auditor (FBX-001..FBX-015)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity triggering non-zero exit code (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_firebase_target(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    if args.json:
        print(
            json.dumps(
                {
                    "auditor": "firebase_rules_baas_auditor",
                    "product": "LS-135 / tool_295",
                    "total_findings": len(findings),
                    "blocking_findings": len(blocking),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.message}")
        print(f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on})")

    return 2 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
