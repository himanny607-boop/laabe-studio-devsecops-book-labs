# Book307 Companion Lab (Lab #106) -- Production Kubernetes Zero-Trust Networking, eBPF & Multi-Tenant Isolation

Zero-dependency Python 3.11+ companion laboratory for **Book307: 2027 Production Kubernetes Zero-Trust Networking, eBPF & Multi-Tenant Isolation** (Laabe Studio).

## Modules

1. `k8s_zerotrust_ebpf_auditor.py` -- 18 deterministic static audit rules (`KZN001`-`KZN018`), readiness scorecard, and OASIS SARIF 2.1.0 exporter.
2. `ebpf_network_policy_and_l7_engine.py` -- Identity-aware Cilium eBPF L3/L4/L7 HTTP/FQDN/CIDR policy evaluator, Cloud IMDS (`169.254.169.254/32`) egress blocker, eBPF conntrack/policy map health monitor, and Tetragon kernel runtime guard.
3. `multitenant_isolation_and_mtls_ledger.py` -- Multi-tenant namespace isolation & PodSecurity `restricted` validator, Gateway host collision detector, SPIFFE mTLS SVID verifier, and tamper-evident HMAC-SHA256 audit ledger.
4. `test_k8s_zerotrust_ebpf_lab_suite.py` -- **330 independent zero-dependency unit tests (100% PASS)**.

## Run Tests (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Scale to production clusters with **LS-195 ($29)** (*Production Kubernetes Zero-Trust Networking, eBPF & Multi-Tenant Isolation Pro Kit*) at <https://laabe-studio.pages.dev/>.
