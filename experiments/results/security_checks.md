# Security and tamper-evidence checks

- Generated: 2026-12-18T20:35:01Z
- Contract: `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` on local Hardhat chain 31337
- Result: **7/7 checks passed**
- Main sample: row 95145, true label malicious, family autoit

| ID | Check | Expected | Observed | Result |
|---|---|---|---|---|
| T1 | Unregistered account calls attest | Transaction reverts; on-chain state unchanged. | reverted=True, state unchanged=True | PASS |
| T2 | Registered detector attests twice for the same sample | Second transaction reverts; stored attestation and verdict unchanged. | reverted=True, state unchanged=True | PASS |
| T3 | Edit stored evidence JSON after on-chain attestation | On-chain verdict unchanged; verifier recomputes keccak256 and flags mismatch. | issues=['evidence_hash_mismatch'], chain unchanged=True, restored ok=True | PASS |
| T4 | Edit off-chain summary verdict | On-chain record unchanged; AVR verifier flags off-chain summary mismatch. The centralized baseline serves its altered summary without detection. | issues=['offchain_summary_mismatch'], restored ok=True; central served 1 -> 0 undetected | PASS |
| T5 | Delete an off-chain evidence file | Verifier fails closed and reports missing evidence; on-chain verdict is unchanged. | issues=['missing_evidence'], restored ok=True | PASS |
| T6 | One detector lies; the other two are honest | No verdict after lying + one honest vote (1-1); the second honest vote finalises the benign 2-of-1 majority; the rogue claim remains on-chain for audit. | after 2 votes finalized=False (1-1); after 3rd finalized=True verdict=benign (1 malicious / 2 benign); verifier ok=True | PASS |
| T7 | Third detector offline; remaining two split 1-1 | No verdict is finalised on-chain (safety over liveness); integrity verification still passes. A centralized operator can still write and serve a verdict directly. | finalized=False, votes=1-1, third attested=False, verifier ok=True; central operator override served verdict=1 | PASS |

## Notes

- T1-T7 are scripted against a fresh deployment via `scripts/tamper_demo.py`.
- The on-chain guarantee is integrity of recorded claims and quorum enforcement, not detector truthfulness; T6 assumes at least two honest detectors.
- Deleting evidence (T5) is an availability attack: the on-chain verdict remains, but the verifier fails closed instead of pretending the evidence exists.
- Local Hardhat automine is a single-node testbed; these checks do not test chain-level attacks or real decentralisation.
