# Book186_EN Reference Audit Suite — CI/CD Supply Chain & Kubernetes Network Zero-Trust

Zero-dependency Python 3.11+ security audit suite accompanying **Book186_EN: CI/CD Supply Chain & Kubernetes Network Zero-Trust**.

## Ecosystem Alignment

| Component | Product / Tool ID | Scope |
| --- | --- | --- |
| `cicd_runner_auditor.py` | **`LS-104`** (`CI/CD GitHubActionsRunnerGuard Pro`) / **`tool_214`** | 20 CI/CD supply chain rules (`CICD-001`..`CICD-020`) |
| `k8s_netpol_auditor.py` | **`LS-105`** (`KubernetesNetworkPolicyGuard Pro`) / **`tool_215`** | 20 Kubernetes/Calico/Cilium rules (`KNET-001`..`KNET-020`) |
| `zerotrust_gate_cli.py` | Unified Dual-Pillar Gate (`LS-104` + `LS-105`) | 5 cross-pillar correlation rules (`ZTX-001`..`ZTX-005`) + JSON / Markdown / OASIS SARIF 2.1.0 |
| `test_cicd_k8s_zerotrust_suite.py` | Verification Suite | 150+ deterministic unit tests (`unittest`, zero third-party packages, `PYC_COUNT = 0`) |

## 45-Rule Catalog Summary

### Pillar A: CI/CD Supply Chain Hardening (`CICD-001`..`CICD-020`)
- **Workflow & Action Pinning (`CICD-001`..`CICD-006`)**: 40-char commit SHA pinning, top-level least-privilege `permissions:`, blocking `write-all`, `actions/checkout` `persist-credentials: false`, `@sha256:` container/service digest pinning, and job `timeout-minutes`.
- **Fork-PR & Script Injection Defense (`CICD-007`..`CICD-012`)**: `pull_request_target` + untrusted head ref checkout detection, `${{ github.event.* }}` shell injection, `workflow_run` artifact verification, blocking `secrets: inherit`, `$GITHUB_ENV`/`$GITHUB_PATH` injection, and hardcoded secret / log echo prevention.
- **OIDC Federation & Ephemeral Runners (`CICD-013`..`CICD-017`)**: Eliminating static cloud keys, strict OIDC `sub`/`ref`/`environment`/`aud` trust policy checks, ephemeral self-hosted runner lifecycle enforcement, outbound egress firewalling (`egress-policy: block`), and protected GitHub `environment:` gates.
- **SLSA Level 3 Provenance & Artifact Signing (`CICD-018`..`CICD-020`)**: Short artifact retention (`<= 14` days), SLSA Level 3 provenance attestation (`actions/attest-build-provenance` / `slsa-github-generator`), and Sigstore Cosign keyless signing.

### Pillar B: Kubernetes Network Zero-Trust (`KNET-001`..`KNET-020`)
- **Namespace Default-Deny Baselines (`KNET-001`..`KNET-005`)**: Default-deny Ingress and Egress (`podSelector: {}`), explicit `policyTypes:`, blocking empty `{}` wildcard rules, and explicit port restrictions.
- **IMDS & Cloud Metadata Egress Blocking (`KNET-006`..`KNET-010`)**: Blocking `169.254.169.254/32` IMDS access, restricting `0.0.0.0/0` internet egress, scoping DNS port 53 strictly to `kube-system` CoreDNS, prohibiting empty `namespaceSelector: {}`, and isolating from the `default` namespace.
- **Calico GlobalNetworkPolicy & Cilium L7 (`KNET-011`..`KNET-016`)**: Cilium L7 HTTP/gRPC allowlists, `toFQDNs` egress domain allowlisting, Calico deterministic `order:` and `tier:` governance, Cilium DNS visibility (`rules.dns`), and blocking control-plane port exposure (`6443`, `2379`, `2380`, `10250`) / unbounded `Pass`.
- **eBPF WireGuard Encryption & Host Isolation (`KNET-017`..`KNET-020`)**: Blocking `hostNetwork`/`hostPID`/`hostIPC` bypasses, prohibiting `NodePort`/`externalIPs`, verifying WireGuard/IPsec transparent pod encryption, and checking Hubble / flow-audit drop observability.

### Cross-Pillar Attack-Path Correlator (`ZTX-001`..`ZTX-005`)
- **`ZTX-001`**: Fork-PR / unpinned runner + open Kubernetes egress -> Secret & C2 exfiltration chain.
- **`ZTX-002`**: Over-broad OIDC claim / static cloud key + unblocked IMDS `169.254.169.254` -> Dual-path cloud takeover.
- **`ZTX-003`**: Persistent / unfiltered self-hosted runner + missing namespace default-deny -> Runner-to-cluster lateral movement.
- **`ZTX-004`**: Unsigned / unattested artifact + missing L7 / FQDN egress policy -> Supply-chain compromise to unrestricted runtime exfiltration.
- **`ZTX-005`**: Over-privileged workflow token / missing deploy gate + `hostNetwork` / unencrypted CNI transport -> Uncontrolled production deployment exposure.

## Quick Usage

```bash
# Run unified audit and emit JSON, Markdown, and OASIS SARIF 2.1.0
PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_gate_cli.py \
  --cicd-path .github/workflows \
  --k8s-path deploy/k8s \
  --min-score 85 \
  --fail-on-severity CRITICAL \
  --format markdown \
  --out-json report.json \
  --out-md brief.md \
  --out-sarif results.sarif
```

## CI/CD SARIF 2.1.0 Gating Example (GitHub Actions)

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  zerotrust-gate:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: step-security/harden-runner@f4a75cfd619ee5ce8d5b864b0d183aff3c69b55a # v2.13.0
        with:
          egress-policy: block
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Run 45-Rule Zero-Trust Gate
        id: zt_gate
        run: |
          PYTHONDONTWRITEBYTECODE=1 python3 -B code_samples/zerotrust_gate_cli.py \
            --cicd-path .github/workflows \
            --k8s-path k8s/ \
            --min-score 85 \
            --out-sarif zerotrust.sarif \
            --format markdown
      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@2d92b76c45b91eb80fc44c74ce3fce0ee94e8f9d # v3.28.11
        with:
          sarif_file: zerotrust.sarif
```

## Running the Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_cicd_k8s_zerotrust_suite.py
```

Deterministic exit codes:
- `0`: Audit passed (`composite_score >= min_score` and no `--fail-on-severity` breach)
- `2`: Policy gate violation (blocks PR merge / deployment)
- `1`: CLI invocation or input path error
