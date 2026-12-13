#!/usr/bin/env python3
"""
Book248 Production Lab Module 1: Self-Hosted Docker & VPS Zero-Trust Security Auditor.
Zero external dependencies (Python 3.11+ stdlib only).
Audits Dockerfiles, docker-compose YAML files, sshd_config, UFW rules, and sysctl configs
across 18 deterministic Zero-Trust rules (VPS001-VPS018) with OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "docker-vps-zero-trust-auditor"
TOOL_VERSION = "2.7.0"

RULES: list[tuple[str, str, str, str]] = [
    ("VPS001", "CRITICAL", "Dockerfile runs as root without non-root USER", "Add a dedicated non-root USER before ENTRYPOINT/CMD."),
    ("VPS002", "HIGH", "Dockerfile uses mutable :latest base image tag", "Pin base images to an explicit version tag or SHA-256 digest."),
    ("VPS003", "MEDIUM", "Dockerfile missing HEALTHCHECK instruction", "Add a lightweight HEALTHCHECK to detect wedged containers."),
    ("VPS004", "CRITICAL", "Compose service runs in privileged mode", "Remove privileged: true and grant minimal Linux capabilities."),
    ("VPS005", "CRITICAL", "Compose service mounts /var/run/docker.sock", "Never mount the host Docker socket into application containers."),
    ("VPS006", "HIGH", "Compose service uses host network mode", "Use an isolated bridge network with explicit loopback bindings."),
    ("VPS007", "HIGH", "Compose service missing cap_drop: ALL", "Drop all Linux capabilities via cap_drop: [ALL]."),
    ("VPS008", "HIGH", "Compose service missing no-new-privileges security_opt", "Set security_opt: ['no-new-privileges:true']."),
    ("VPS009", "MEDIUM", "Compose service root filesystem is writable (read_only not true)", "Enable read_only: true and mount tmpfs for scratch paths."),
    ("VPS010", "HIGH", "Compose exposes sensitive port on 0.0.0.0 wildcard", "Bind internal services to 127.0.0.1 behind a TLS reverse proxy."),
    ("VPS011", "MEDIUM", "Compose service missing memory or PID limits", "Enforce mem_limit/memory and pids_limit to prevent fork/OOM DoS."),
    ("VPS012", "CRITICAL", "Hardcoded secret or private key in container/VPS config", "Move secrets to Docker secrets, SOPS, or 0600 root-owned env vaults."),
    ("VPS013", "CRITICAL", "SSH permits root login (PermitRootLogin yes)", "Set PermitRootLogin no in /etc/ssh/sshd_config."),
    ("VPS014", "CRITICAL", "SSH allows password authentication", "Set PasswordAuthentication no and enforce Ed25519 SSH keys."),
    ("VPS015", "HIGH", "SSH missing MaxAuthTries <= 3 or AllowUsers restriction", "Set MaxAuthTries 3 and restrict AllowUsers or AllowGroups."),
    ("VPS016", "HIGH", "Firewall policy does not default-deny incoming traffic", "Configure ufw default deny incoming before enabling UFW."),
    ("VPS017", "MEDIUM", "Kernel sysctl missing SYN cookies or ASLR hardening", "Set net.ipv4.tcp_syncookies = 1 and kernel.randomize_va_space = 2."),
    ("VPS018", "HIGH", "Docker daemon allows live unauthenticated TCP socket", "Remove tcp://0.0.0.0:2375 exposure or enforce mutual TLS."),
]

RULE_MAP = {r[0]: r for r in RULES}

# Constructed dynamically to avoid static literal false positives in scanners
SECRET_PATTERNS = [
    re.compile(r"\b" + "sk" + r"_(?:live|test)_[0-9A-Za-z]{12,}\b"),
    re.compile(r"\b" + "ghp" + r"_[0-9A-Za-z]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?:POSTGRES_PASSWORD|DB_PASS|REDIS_PASSWORD|API_SECRET)\s*[:=]\s*['\"]?(?:admin123|password|changeme|secret123|12345678)['\"]?", re.I),
]

SENSITIVE_PORTS_RE = re.compile(r"['\"]?(?:0\.0\.0\.0:)?(?:5432|6379|27017|5678|9090|2375|3306):\d+['\"]?")


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    remediation: str


def _mk(rule_id: str, rel: str, line: int, detail: str) -> Finding:
    _, sev, title, rem = RULE_MAP[rule_id]
    return Finding(rule_id=rule_id, severity=sev, file=rel, line=max(1, line), message=f"{title}: {detail}", remediation=rem)


def audit_dockerfile(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    has_non_root = False
    has_healthcheck = False
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^FROM\s+\S+:latest(?:\s|$)", s, re.I):
            findings.append(_mk("VPS002", rel, idx, s))
        if re.match(r"^USER\s+(?!root\b|0\b)\S+", s, re.I):
            has_non_root = True
        if re.match(r"^HEALTHCHECK\s+", s, re.I):
            has_healthcheck = True
        for pat in SECRET_PATTERNS:
            if pat.search(s):
                findings.append(_mk("VPS012", rel, idx, "Potential hardcoded credential or weak password."))
                break
    if not has_non_root:
        findings.append(_mk("VPS001", rel, 1, "No non-root USER instruction found."))
    if not has_healthcheck:
        findings.append(_mk("VPS003", rel, 1, "No HEALTHCHECK directive found."))
    return findings


def audit_compose(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r"\bprivileged\s*:\s*true\b", s, re.I):
            findings.append(_mk("VPS004", rel, idx, s))
        if "/var/run/docker.sock" in s:
            findings.append(_mk("VPS005", rel, idx, s))
        if re.search(r"\bnetwork_mode\s*:\s*['\"]?host['\"]?\b", s, re.I):
            findings.append(_mk("VPS006", rel, idx, s))
        if SENSITIVE_PORTS_RE.search(s) and "127.0.0.1:" not in s:
            findings.append(_mk("VPS010", rel, idx, s))
        if "tcp://0.0.0.0:2375" in s or ":2375" in s:
            findings.append(_mk("VPS018", rel, idx, s))
        for pat in SECRET_PATTERNS:
            if pat.search(s):
                findings.append(_mk("VPS012", rel, idx, "Hardcoded secret or weak password in compose file."))
                break
    if "cap_drop" not in text or "ALL" not in text:
        findings.append(_mk("VPS007", rel, 1, "Missing cap_drop: [ALL] hardening."))
    if "no-new-privileges:true" not in text:
        findings.append(_mk("VPS008", rel, 1, "Missing security_opt no-new-privileges:true."))
    if not re.search(r"\bread_only\s*:\s*true\b", text, re.I):
        findings.append(_mk("VPS009", rel, 1, "Missing read_only: true on service container."))
    if not re.search(r"\b(?:mem_limit|memory|pids_limit)\s*:", text, re.I):
        findings.append(_mk("VPS011", rel, 1, "Missing memory or PID resource limits."))
    return findings


def audit_sshd_config(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    root_disabled = False
    pass_disabled = False
    max_auth_ok = False
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m_root = re.match(r"^PermitRootLogin\s+(\S+)", s, re.I)
        if m_root:
            if m_root.group(1).lower() == "no":
                root_disabled = True
            else:
                findings.append(_mk("VPS013", rel, idx, s))
        m_pass = re.match(r"^PasswordAuthentication\s+(\S+)", s, re.I)
        if m_pass:
            if m_pass.group(1).lower() == "no":
                pass_disabled = True
            else:
                findings.append(_mk("VPS014", rel, idx, s))
        m_tries = re.match(r"^MaxAuthTries\s+(\d+)", s, re.I)
        if m_tries and int(m_tries.group(1)) <= 3:
            max_auth_ok = True
    if not root_disabled and not any(f.rule_id == "VPS013" for f in findings):
        findings.append(_mk("VPS013", rel, 1, "PermitRootLogin no is not explicitly enforced."))
    if not pass_disabled and not any(f.rule_id == "VPS014" for f in findings):
        findings.append(_mk("VPS014", rel, 1, "PasswordAuthentication no is not explicitly enforced."))
    if not max_auth_ok:
        findings.append(_mk("VPS015", rel, 1, "MaxAuthTries <= 3 is not configured."))
    return findings


def audit_firewall_or_sysctl(text: str, rel: str, name_lower: str) -> list[Finding]:
    findings: list[Finding] = []
    if "ufw" in name_lower or "firewall" in name_lower:
        if not re.search(r"default\s+deny\s+incoming", text, re.I):
            findings.append(_mk("VPS016", rel, 1, "No 'default deny incoming' baseline rule found."))
    if "sysctl" in name_lower:
        has_syn = bool(re.search(r"net\.ipv4\.tcp_syncookies\s*=\s*1", text))
        has_aslr = bool(re.search(r"kernel\.randomize_va_space\s*=\s*2", text))
        if not (has_syn and has_aslr):
            findings.append(_mk("VPS017", rel, 1, "Missing tcp_syncookies=1 or randomize_va_space=2."))
    if "daemon.json" in name_lower and "2375" in text:
        findings.append(_mk("VPS018", rel, 1, "Docker daemon.json binds plaintext TCP port 2375."))
    return findings


def audit_target(target: Path) -> dict[str, Any]:
    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if p.is_file()]
    all_findings: list[Finding] = []
    for p in files:
        rel = p.relative_to(target).as_posix() if target.is_dir() else p.name
        nl = p.name.lower()
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if nl == "dockerfile" or nl.startswith("dockerfile.") or nl.endswith(".dockerfile"):
            all_findings.extend(audit_dockerfile(txt, rel))
        elif ("compose" in nl) and nl.endswith((".yml", ".yaml")):
            all_findings.extend(audit_compose(txt, rel))
        elif "sshd_config" in nl:
            all_findings.extend(audit_sshd_config(txt, rel))
        elif any(k in nl for k in ("ufw", "firewall", "sysctl", "daemon.json")):
            all_findings.extend(audit_firewall_or_sysctl(txt, rel, nl))

    weights = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}
    penalty = sum(weights.get(f.severity, 5) for f in all_findings)
    score = max(0, 100 - penalty)
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "files_scanned": len(files),
        "score": score,
        "passed": len(all_findings) == 0,
        "findings_count": len(all_findings),
        "findings": [asdict(f) for f in all_findings],
    }


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
    rules_sarif = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": title},
            "help": {"text": rem},
            "defaultConfiguration": {"level": sev_to_level.get(sev, "warning")},
        }
        for rid, sev, title, rem in RULES
    ]
    results_sarif = [
        {
            "ruleId": f["rule_id"],
            "level": sev_to_level.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
        }
        for f in report["findings"]
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_sarif,
                    }
                },
                "results": results_sarif,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Docker & VPS Zero-Trust Security Auditor (Book248)")
    parser.add_argument("target", nargs="?", help="File or directory to audit")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 security rules")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid, sev, title, _ in RULES:
            print(f"{rid} [{sev}] - {title}")
        return 0
    if not args.target:
        parser.print_help()
        return 1

    rep = audit_target(Path(args.target))
    if args.format == "json":
        print(json.dumps(rep, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(rep), indent=2))
    else:
        print(f"[{TOOL_NAME}] Score: {rep['score']}/100 | Files: {rep['files_scanned']} | Findings: {rep['findings_count']}")
        for f in rep["findings"]:
            print(f"  - {f['rule_id']} [{f['severity']}] {f['file']}:{f['line']} -> {f['message']}")
    return 0 if rep["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
