# Book 384 Companion Lab (Lab #145)

**Book:** *Enterprise AI Red-Teaming: Defending Prompt Supply Chains & Data Exfiltration (2027 Edition)*
**Catalog:** Laabe Studio · QuanTong Master Inc. · 100% Zero Third-Party Dependencies (Python 3.11+ Stdlib Only) · MIT License

## Files
- `ai_redteam_policy_auditor.py` — 18 deterministic AI Red-Teaming, Prompt Supply-Chain & Exfiltration Defense rules (`AIRT001`–`AIRT018`) with OASIS SARIF 2.1.0 output
- `prompt_supply_chain_and_exfil_engine.py` — `PromptSupplyChainVerifier`, `ExfiltrationBeaconDetector` & `RedTeamAttackSurfaceScorer`
- `ai_redteam_attestation_ledger_and_gate.py` — `AiRedTeamAttestationLedger` (HMAC-SHA256 chained), `AiRedTeamDriftMonitor` (7 runtime signals) & `AiRedTeamReleaseGate`
- `test_ai_redteam_suite.py` — **625 offline Python 3.11+ unit tests**

## Run Offline Verification (625 Unit Tests)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
