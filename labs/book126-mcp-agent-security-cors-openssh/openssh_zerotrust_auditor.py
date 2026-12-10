#!/usr/bin/env python3
"""
OpenSSH Zero-Trust & Certificate CA Hardening Auditor (Zero-Dependency Python 3.11+)
Companion Reference Implementation for Book126 / LS-60 / tool_94.

Implements 20 deterministic rules (SSH-001 .. SSH-020):
- Full sshd_config parser with Match-block override detection
- Password/root/empty-password elimination & public-key/CA-certificate enforcement
- TrustedUserCAKeys, RevokedKeys (KRL), and AuthorizedPrincipalsFile checks
- Post-quantum hybrid KEX (sntrup761x25519 / mlkem768x25519), AEAD Ciphers, and EtM MACs
- Port-forwarding, GatewayPorts, PermitTunnel, X11, and Agent-forwarding lockdown
- Short-lived SSH user certificate metadata & lifetime auditing
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class SshFinding:
    rule_id: str
    severity: str
    domain: str
    target: str
    message: str
    remediation: str
    cwe: str = "CWE-287"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "domain": self.domain,
            "target": self.target,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


WEAK_KEX = frozenset({
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
})

PQ_HYBRID_KEX = frozenset({
    "sntrup761x25519-sha512@openssh.com",
    "sntrup761x25519-sha512",
    "mlkem768x25519-sha256",
})

WEAK_CIPHERS = frozenset({
    "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc",
})

STRONG_AEAD_CIPHERS = frozenset({
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
})

WEAK_MACS = frozenset({
    "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
    "umac-64@openssh.com", "hmac-ripemd160",
})


def parse_sshd_config(text: str) -> Tuple[Dict[str, List[str]], List[Tuple[str, Dict[str, List[str]]]]]:
    """
    Parse OpenSSH sshd_config into:
    - global_opts: first-match-wins directive values (lowercase keys)
    - match_blocks: list of (match_condition, opts_dict)
    Note: OpenSSH uses first-obtained value for most directives outside Match blocks.
    """
    global_opts: Dict[str, List[str]] = {}
    match_blocks: List[Tuple[str, Dict[str, List[str]]]] = []
    current_match: Optional[Tuple[str, Dict[str, List[str]]]] = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments outside quotes (conservative)
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "match":
            current_match = (val, {})
            match_blocks.append(current_match)
            continue
        target_dict = current_match[1] if current_match is not None else global_opts
        target_dict.setdefault(key, []).append(val)

    return global_opts, match_blocks


def _first(opts: Dict[str, List[str]], key: str, default: Optional[str] = None) -> Optional[str]:
    vals = opts.get(key.lower())
    return vals[0] if vals else default


def _parse_int(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    m = re.match(r"^(\d+)", val.strip())
    return int(m.group(1)) if m else None


def audit_sshd_config(
    config_text: str,
    target_name: str = "sshd_config",
    sample_certs: Optional[List[Dict[str, Any]]] = None,
) -> List[SshFinding]:
    """Run all 20 deterministic OpenSSH Zero-Trust security rules (SSH-001 .. SSH-020)."""
    findings: List[SshFinding] = []
    g, matches = parse_sshd_config(config_text)

    # SSH-001: PermitRootLogin must be 'no'
    root_login = (_first(g, "permitrootlogin") or "prohibit-password").lower()
    if root_login != "no":
        sev = "CRITICAL" if root_login == "yes" else "HIGH"
        findings.append(SshFinding(
            "SSH-001", sev, "openssh", target_name,
            f"PermitRootLogin is '{root_login}' instead of 'no'.",
            "Set 'PermitRootLogin no' and require audited non-root principal escalation.",
            "CWE-250",
        ))

    # SSH-002: PasswordAuthentication must be 'no'
    pwd_auth = (_first(g, "passwordauthentication") or "yes").lower()
    if pwd_auth != "no":
        findings.append(SshFinding(
            "SSH-002", "CRITICAL", "openssh", target_name,
            f"PasswordAuthentication is '{pwd_auth}', exposing SSH to credential stuffing and brute force.",
            "Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no'.",
            "CWE-307",
        ))

    # SSH-003: PermitEmptyPasswords must be 'no' & KbdInteractiveAuthentication 'no'
    empty_pwd = (_first(g, "permitemptypasswords") or "no").lower()
    kbd_auth = (_first(g, "kbdinteractiveauthentication") or _first(g, "challengeresponseauthentication") or "yes").lower()
    if empty_pwd == "yes":
        findings.append(SshFinding(
            "SSH-003", "CRITICAL", "openssh", target_name,
            "PermitEmptyPasswords is explicitly enabled ('yes').",
            "Set 'PermitEmptyPasswords no'.",
            "CWE-287",
        ))
    if kbd_auth != "no":
        findings.append(SshFinding(
            "SSH-003", "HIGH", "openssh", target_name,
            f"KbdInteractiveAuthentication is '{kbd_auth}', which may bypass PasswordAuthentication no via PAM.",
            "Set 'KbdInteractiveAuthentication no' unless backed by hardware FIDO2/U2F PAM.",
            "CWE-287",
        ))

    # SSH-004: PubkeyAuthentication must be 'yes' & AuthenticationMethods enforced
    pubkey_auth = (_first(g, "pubkeyauthentication") or "yes").lower()
    auth_methods = (_first(g, "authenticationmethods") or "").lower()
    if pubkey_auth != "yes":
        findings.append(SshFinding(
            "SSH-004", "CRITICAL", "openssh", target_name,
            f"PubkeyAuthentication is '{pubkey_auth}', disabling cryptographic key/certificate authentication.",
            "Set 'PubkeyAuthentication yes' and 'AuthenticationMethods publickey'.",
            "CWE-287",
        ))
    elif "publickey" not in auth_methods:
        findings.append(SshFinding(
            "SSH-004", "MEDIUM", "openssh", target_name,
            "AuthenticationMethods is not explicitly pinned to 'publickey' (or 'publickey,keyboard-interactive').",
            "Set 'AuthenticationMethods publickey' to prevent fallback auth methods.",
            "CWE-287",
        ))

    # SSH-005: Zero-Trust Certificate Authority (TrustedUserCAKeys) must be configured
    ca_keys = _first(g, "trustedusercakeys")
    if not ca_keys:
        findings.append(SshFinding(
            "SSH-005", "HIGH", "openssh", target_name,
            "TrustedUserCAKeys is not configured; host relies on static long-lived authorized_keys sprawl.",
            "Configure 'TrustedUserCAKeys /etc/ssh/user_ca.pub' with short-lived CA-signed user certificates.",
            "CWE-295",
        ))

    # SSH-006: Certificate Revocation List (RevokedKeys KRL) must be configured alongside CA
    revoked_keys = _first(g, "revokedkeys")
    if not revoked_keys:
        findings.append(SshFinding(
            "SSH-006", "HIGH", "openssh", target_name,
            "RevokedKeys (KRL) is missing; compromised SSH keys or certificates cannot be revoked immediately.",
            "Configure 'RevokedKeys /etc/ssh/revoked_keys.krl' synced automatically from your CA.",
            "CWE-299",
        ))

    # SSH-007: AuthorizedPrincipalsFile / AuthorizedKeysFile strict scoping
    principals_file = _first(g, "authorizedprincipalsfile")
    if ca_keys and not principals_file:
        findings.append(SshFinding(
            "SSH-007", "HIGH", "openssh", target_name,
            "TrustedUserCAKeys enabled without AuthorizedPrincipalsFile, falling back to OS username matching.",
            "Set 'AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u' to enforce least-privilege role principals.",
            "CWE-863",
        ))
    auth_keys_file = _first(g, "authorizedkeysfile")
    if ca_keys and auth_keys_file and auth_keys_file.lower() != "none":
        findings.append(SshFinding(
            "SSH-007", "MEDIUM", "openssh", target_name,
            f"Static AuthorizedKeysFile ('{auth_keys_file}') remains active alongside CA certificates.",
            "Set 'AuthorizedKeysFile none' once certificate migration completes to eliminate shadow keys.",
            "CWE-269",
        ))

    # SSH-008: Key Exchange (KexAlgorithms) — reject weak SHA-1/NIST and require PQ hybrid
    kex_raw = _first(g, "kexalgorithms")
    if not kex_raw:
        findings.append(SshFinding(
            "SSH-008", "MEDIUM", "openssh", target_name,
            "KexAlgorithms not explicitly pinned; defaults vary across distro builds.",
            "Pin 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256'.",
            "CWE-327",
        ))
    else:
        kex_list = [k.strip() for k in kex_raw.split(",") if k.strip()]
        bad_kex = sorted(WEAK_KEX.intersection(kex_list))
        if bad_kex:
            findings.append(SshFinding(
                "SSH-008", "HIGH", "openssh", target_name,
                f"Weak or legacy KexAlgorithms permitted: {', '.join(bad_kex)}.",
                "Remove SHA-1 and legacy DH/NIST KEX; keep only PQ-hybrid and curve25519-sha256.",
                "CWE-327",
            ))
        if not PQ_HYBRID_KEX.intersection(kex_list):
            findings.append(SshFinding(
                "SSH-008", "MEDIUM", "openssh", target_name,
                "KexAlgorithms lacks post-quantum hybrid key exchange (mlkem768x25519 / sntrup761x25519).",
                "Prioritize 'mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com' against harvest-now-decrypt-later.",
                "CWE-327",
            ))

    # SSH-009: Ciphers — reject CBC/RC4/3DES and require AEAD
    ciphers_raw = _first(g, "ciphers")
    if not ciphers_raw:
        findings.append(SshFinding(
            "SSH-009", "MEDIUM", "openssh", target_name,
            "Ciphers directive not explicitly hardened to AEAD suites.",
            "Set 'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com'.",
            "CWE-327",
        ))
    else:
        c_list = [c.strip() for c in ciphers_raw.split(",") if c.strip()]
        bad_c = sorted(WEAK_CIPHERS.intersection(c_list))
        if bad_c:
            findings.append(SshFinding(
                "SSH-009", "CRITICAL", "openssh", target_name,
                f"Broken/CBC/stream ciphers enabled: {', '.join(bad_c)}.",
                "Remove all CBC/3DES/RC4 ciphers and allow only AEAD ciphers (ChaCha20-Poly1305 / AES-GCM).",
                "CWE-327",
            ))
        elif not STRONG_AEAD_CIPHERS.intersection(c_list):
            findings.append(SshFinding(
                "SSH-009", "HIGH", "openssh", target_name,
                "No AEAD cipher found in Ciphers configuration.",
                "Configure chacha20-poly1305@openssh.com and aes256-gcm@openssh.com.",
                "CWE-327",
            ))

    # SSH-010: MACs — reject MD5/SHA1/non-EtM
    macs_raw = _first(g, "macs")
    if not macs_raw:
        findings.append(SshFinding(
            "SSH-010", "MEDIUM", "openssh", target_name,
            "MACs directive not explicitly restricted to Encrypt-then-MAC (EtM) SHA-2/UMAC-128.",
            "Set 'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com'.",
            "CWE-327",
        ))
    else:
        m_list = [m.strip() for m in macs_raw.split(",") if m.strip()]
        bad_m = sorted(WEAK_MACS.intersection(m_list))
        non_etm = [m for m in m_list if not m.endswith("-etm@openssh.com")]
        if bad_m:
            findings.append(SshFinding(
                "SSH-010", "HIGH", "openssh", target_name,
                f"Weak MAC algorithms permitted: {', '.join(bad_m)}.",
                "Remove MD5, SHA-1, and 64-bit MACs; use only *-etm@openssh.com algorithms.",
                "CWE-327",
            ))
        elif non_etm:
            findings.append(SshFinding(
                "SSH-010", "MEDIUM", "openssh", target_name,
                f"Non-Encrypt-then-MAC algorithms enabled: {', '.join(non_etm)}.",
                "Restrict MACs to *-etm@openssh.com to prevent Terrapin-class sequence manipulation.",
                "CWE-327",
            ))

    # SSH-011: HostKey algorithms & Ed25519 enforcement
    host_keys = g.get("hostkey", [])
    if any("dsa" in hk.lower() for hk in host_keys):
        findings.append(SshFinding(
            "SSH-011", "CRITICAL", "openssh", target_name,
            "Deprecated DSA HostKey configured.",
            "Remove ssh_host_dsa_key and use ssh_host_ed25519_key (optionally signed by Host CA).",
            "CWE-327",
        ))
    if host_keys and not any("ed25519" in hk.lower() for hk in host_keys):
        findings.append(SshFinding(
            "SSH-011", "MEDIUM", "openssh", target_name,
            "No Ed25519 HostKey configured.",
            "Add 'HostKey /etc/ssh/ssh_host_ed25519_key' and publish HostCertificate.",
            "CWE-327",
        ))

    # SSH-012: Port Forwarding & Tunneling Pivot Lockdown
    tcp_fwd = (_first(g, "allowtcpforwarding") or "yes").lower()
    gw_ports = (_first(g, "gatewayports") or "no").lower()
    tunnel = (_first(g, "permittunnel") or "no").lower()
    if tcp_fwd != "no":
        findings.append(SshFinding(
            "SSH-012", "HIGH", "openssh", target_name,
            f"AllowTcpForwarding is '{tcp_fwd}', allowing SSH lateral-movement tunneling to localhost services.",
            "Set 'AllowTcpForwarding no', 'GatewayPorts no', and 'PermitTunnel no' globally.",
            "CWE-284",
        ))
    if gw_ports != "no" or tunnel != "no":
        findings.append(SshFinding(
            "SSH-012", "CRITICAL", "openssh", target_name,
            f"Network tunneling exposed (GatewayPorts={gw_ports}, PermitTunnel={tunnel}).",
            "Set both 'GatewayPorts no' and 'PermitTunnel no'.",
            "CWE-284",
        ))

    # SSH-013: Agent Forwarding & X11 Forwarding lockdown
    agent_fwd = (_first(g, "allowagentforwarding") or "yes").lower()
    x11_fwd = (_first(g, "x11forwarding") or "no").lower()
    if agent_fwd != "no":
        findings.append(SshFinding(
            "SSH-013", "HIGH", "openssh", target_name,
            f"AllowAgentForwarding is '{agent_fwd}', risking SSH agent socket hijacking on compromised bastions.",
            "Set 'AllowAgentForwarding no' and use ProxyJump (-J) instead.",
            "CWE-269",
        ))
    if x11_fwd != "no":
        findings.append(SshFinding(
            "SSH-013", "MEDIUM", "openssh", target_name,
            f"X11Forwarding is '{x11_fwd}', expanding GUI attack surface.",
            "Set 'X11Forwarding no'.",
            "CWE-284",
        ))

    # SSH-014: Authentication throttling (MaxAuthTries <= 3, LoginGraceTime <= 30)
    max_tries = _parse_int(_first(g, "maxauthtries"))
    grace = _parse_int(_first(g, "logingracetime"))
    if max_tries is None or max_tries > 3:
        findings.append(SshFinding(
            "SSH-014", "MEDIUM", "openssh", target_name,
            f"MaxAuthTries is {max_tries} (must be <= 3).",
            "Set 'MaxAuthTries 3' and 'MaxSessions 2'.",
            "CWE-307",
        ))
    if grace is None or grace == 0 or grace > 30:
        findings.append(SshFinding(
            "SSH-014", "MEDIUM", "openssh", target_name,
            f"LoginGraceTime is {grace}s (must be 1..30s to prevent pre-auth slot exhaustion).",
            "Set 'LoginGraceTime 30' and configure PerSourceMaxStartups.",
            "CWE-400",
        ))

    # SSH-015: Idle session timeouts (ClientAliveInterval <= 300, ClientAliveCountMax <= 2)
    alive_int = _parse_int(_first(g, "clientaliveinterval"))
    alive_cnt = _parse_int(_first(g, "clientalivecountmax"))
    if alive_int is None or alive_int == 0 or alive_int > 300:
        findings.append(SshFinding(
            "SSH-015", "MEDIUM", "openssh", target_name,
            f"ClientAliveInterval is {alive_int}s (must be 1..300s for idle session termination).",
            "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 2'.",
            "CWE-613",
        ))
    if alive_cnt is None or alive_cnt > 2:
        findings.append(SshFinding(
            "SSH-015", "LOW", "openssh", target_name,
            f"ClientAliveCountMax is {alive_cnt} (recommended <= 2).",
            "Set 'ClientAliveCountMax 2'.",
            "CWE-613",
        ))

    # SSH-016: Verbose forensic logging (LogLevel VERBOSE) & StrictModes yes
    log_level = (_first(g, "loglevel") or "INFO").upper()
    strict_modes = (_first(g, "strictmodes") or "yes").lower()
    if log_level not in ("VERBOSE", "DEBUG", "DEBUG1"):
        findings.append(SshFinding(
            "SSH-016", "MEDIUM", "openssh", target_name,
            f"LogLevel is '{log_level}'; key fingerprints and certificate serial numbers are not logged.",
            "Set 'LogLevel VERBOSE' to record certificate serial, key ID, and CA fingerprint on every login.",
            "CWE-778",
        ))
    if strict_modes != "yes":
        findings.append(SshFinding(
            "SSH-016", "HIGH", "openssh", target_name,
            "StrictModes is disabled, allowing world-writable ~/.ssh key files.",
            "Set 'StrictModes yes'.",
            "CWE-732",
        ))

    # SSH-017: PermitUserEnvironment & IgnoreRhosts & HostbasedAuthentication
    if (_first(g, "permituserenvironment") or "no").lower() != "no":
        findings.append(SshFinding(
            "SSH-017", "HIGH", "openssh", target_name,
            "PermitUserEnvironment is enabled, allowing LD_PRELOAD / PATH hijacking before shell restrictions.",
            "Set 'PermitUserEnvironment no'.",
            "CWE-426",
        ))
    if (_first(g, "hostbasedauthentication") or "no").lower() != "no":
        findings.append(SshFinding(
            "SSH-017", "HIGH", "openssh", target_name,
            "HostbasedAuthentication is enabled, weakening per-user identity boundaries.",
            "Set 'HostbasedAuthentication no' and 'IgnoreRhosts yes'.",
            "CWE-287",
        ))

    # SSH-018: Explicit AllowUsers / AllowGroups allowlist
    if not g.get("allowusers") and not g.get("allowgroups"):
        findings.append(SshFinding(
            "SSH-018", "MEDIUM", "openssh", target_name,
            "Neither AllowUsers nor AllowGroups is defined; any local Unix account may attempt SSH login.",
            "Restrict access via 'AllowGroups ssh-prod-operators' or explicit AllowUsers.",
            "CWE-284",
        ))

    # SSH-019: Match-block security downgrade detection
    for cond, mopts in matches:
        if (_first(mopts, "passwordauthentication") or "").lower() == "yes":
            findings.append(SshFinding(
                "SSH-019", "CRITICAL", "openssh", f"{target_name}:Match({cond})",
                f"Match block '{cond}' re-enables PasswordAuthentication yes, overriding global hardening.",
                "Remove PasswordAuthentication yes from Match blocks; migrate legacy automation to CA certificates.",
                "CWE-287",
            ))
        if (_first(mopts, "permitrootlogin") or "").lower() == "yes":
            findings.append(SshFinding(
                "SSH-019", "CRITICAL", "openssh", f"{target_name}:Match({cond})",
                f"Match block '{cond}' re-enables PermitRootLogin yes.",
                "Eliminate root SSH login inside Match blocks.",
                "CWE-250",
            ))
        if (_first(mopts, "allowtcpforwarding") or "").lower() == "yes":
            findings.append(SshFinding(
                "SSH-019", "HIGH", "openssh", f"{target_name}:Match({cond})",
                f"Match block '{cond}' re-enables AllowTcpForwarding yes.",
                "Remove AllowTcpForwarding overrides or scope strictly with PermitOpen host:port.",
                "CWE-284",
            ))

    # SSH-020: Short-lived SSH User Certificate metadata audit (if provided)
    for cert in sample_certs or []:
        cid = str(cert.get("key_id", "unknown-cert"))
        ttl_hours = float(cert.get("valid_hours", 9999))
        principals = cert.get("principals", [])
        extensions = set(cert.get("extensions", []))
        if ttl_hours > 8.0:
            findings.append(SshFinding(
                "SSH-020", "HIGH", "openssh", f"cert:{cid}",
                f"SSH user certificate '{cid}' TTL ({ttl_hours}h) exceeds 8-hour Zero-Trust ceiling.",
                "Issue ephemeral SSH user certificates with TTL <= 8h (recommended 1h–4h) bound to OIDC/FIDO2 login.",
                "CWE-613",
            ))
        if not principals or "*" in principals or "root" in principals:
            findings.append(SshFinding(
                "SSH-020", "CRITICAL", "openssh", f"cert:{cid}",
                f"SSH user certificate '{cid}' has empty, wildcard, or root principals: {principals}.",
                "Bind certificates to explicit non-root role principals (e.g., 'sre-readonly').",
                "CWE-250",
            ))
        risky_ext = sorted(extensions.intersection({"permit-port-forwarding", "permit-agent-forwarding", "permit-X11-forwarding"}))
        if risky_ext:
            findings.append(SshFinding(
                "SSH-020", "HIGH", "openssh", f"cert:{cid}",
                f"SSH user certificate '{cid}' grants risky forwarding extensions: {', '.join(risky_ext)}.",
                "Strip permit-port-forwarding, permit-agent-forwarding, and permit-X11-forwarding at CA signing time.",
                "CWE-269",
            ))

    return findings
