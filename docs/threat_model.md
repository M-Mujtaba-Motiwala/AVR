# Threat model

This note is the standalone summary of the threat model used in the design and evaluation. It matches §3 and §5.5 of [`report/report.md`](report/report.md), the checks in [`evaluation.md`](evaluation.md) §4, and the scripted results in `experiments/results/security_checks.md`.

## 1. Assets and actors

| Asset | Where it lives | Why it matters |
|---|---|---|
| Final verdict for a sample | `ThreatRegistry` (on-chain) | Authoritative answer consumers rely on |
| Per-detector attestation (verdict, `confidenceBps`, `modelId`, `evidenceHash`, timestamp) | `ThreatRegistry` (on-chain) | Non-repudiable record of what each detector claimed |
| Detector membership | Contract constructor, immutable | Decides whose attestations count toward quorum |
| Canonical JSON evidence per (sample, detector) | Off-chain files | Lets anyone verify the claim behind each attestation |
| Feature vectors, models, probabilities, labels, metadata | Off-chain | Bulk data; never published |

**Actors:** three registered detector operators (D1 LightGBM, D2 ExtraTrees, D3 logistic regression); consumers reading verdicts and evidence; the registry operator. In the centralized baseline the operator is also the single trusted writer. An unregistered external caller models an outsider trying to write directly.

## 2. Trust assumptions

- The three configured detector accounts and their keys behave as configured on the local Hardhat testbed. These are public test keys; key management is out of scope.
- **At least two of the three detectors are honest** whenever the threat is a lying detector. The contract can outvote one rogue; it cannot outvote two.
- `keccak256` is collision-resistant, and the deployed contract bytecode is the compiled source in `chain/contracts/ThreatRegistry.sol`.
- BODMAS labels are treated as ground truth despite possible label noise.
- **Availability of off-chain evidence is assumed, not guaranteed.** Deleting evidence does not forge a verdict; it makes verification fail closed. Content-addressed storage is future work.
- The local single-node Hardhat chain is a testbed for contract semantics and cost, **not** a decentralisation assumption.

## 3. In-scope adversaries and failures

| ID | Adversary / failure | Mechanism | Expected outcome | Check |
|---|---|---|---|---|
| A1 | Unregistered account calls `attest` | `isDetector[msg.sender]` | Revert `not detector`; no state change | T1 |
| A2 | Registered detector replays/duplicates an attestation | `attestation.exists` | Revert `already attested`; original state unchanged | T2 |
| A3 | Invalid inputs (verdict > 1, confidence > 10000, zero hashes) | Input validation | Revert; no state change | Hardhat tests |
| A4 | One malicious, compromised or faulty registered detector submits a false verdict | 2-of-3 finalisation; later claims stored | Honest majority finalises; rogue vote stays on-chain for audit | T6 |
| A5 | Off-chain evidence file edited after attestation | `keccak256(file bytes)` recomputed against `evidenceHash` | Verifier fails `evidence_hash_mismatch`; on-chain verdict unchanged | T3 |
| A6 | Off-chain summary verdict edited | On-chain state compared with off-chain summary | Verifier fails `offchain_summary_mismatch`; chain unchanged. Centralized baseline serves the edited value with no error; external audit exposes the contradiction | T4 |
| A7 | Off-chain evidence file deleted | Presence check | Verifier fails closed `missing_evidence`; on-chain verdict still exists | T5 |
| A8 | Third detector offline and remaining two disagree | `QUORUM = 2` | 1–1 split remains unfinalised; safety over liveness | T7 |
| A9 | Identity spoofing in direct transactions | `msg.sender` must be a registered account | Revert `not detector` | T1 |
| A10 | Registry operator tries to rewrite or delete a finalised verdict | No owner/admin/upgrade or mutating function exists | Cannot alter contract state; only honest attestations can write | Contract tests |

## 4. Out of scope

- **Collusion or compromise of two or more detectors**, and detector key theft or host compromise.
- **Chain-level attacks:** majority hash power, reorgs, eclipse, censorship, denial of service, node compromise. Hardhat automine is a single-node local testbed and provides none of the corresponding guarantees.
- **Governance and Sybil resistance:** membership is fixed to three addresses at deployment; onboarding, staking, dynamic membership and slashing are not implemented.
- **Compiler and supply-chain attacks** beyond pinning versions (Hardhat 3.25.0, Solidity 0.8.39) and keeping the contract dependency-free.
- **Adversarial ML and concept drift:** evasion, feature perturbation, poisoning, zero-day malware, temporal drift. The evaluation uses a single random split and publicly available BODMAS features.
- **Privacy:** sample hashes and evidence hashes on a public ledger would be dictionary-attackable; salted/keyed commitments and private evidence storage are future work.
- **Malware handling:** acquiring, storing, generating or executing binaries, and dynamic analysis. Only pre-extracted static features and metadata are used.
- **Durable off-chain availability:** replication, pinning, content addressing or archival of evidence.
- **Public-network fees and latency:** no public-chain deployment; the fiat conversion in the report and slides is illustrative only.

## 5. What the guarantee is — and is not

- **Is guaranteed (under the assumptions):** an authorised detector's claim, once attested, cannot be silently changed or removed by an administrator; the final verdict is computed by the fixed 2-of-3 rule and never changed by later attestations; the verifier fails closed whenever off-chain evidence, summary or index disagrees with on-chain anchors.
- **Is not guaranteed:** that a detector's verdict is *correct*. The verifier proves that the evidence bytes match the `evidenceHash` the detector attested and that the recorded fields agree with the chain; it cannot prove the detector computed honestly or that a label is true. Outvoting one rogue detector works only because the other two are assumed honest (T6 demonstrates the mechanics, not detector honesty).
- **Connected threat:** T6 leaves the rogue claim on-chain and visible — integrity is achieved by preserving dissent, not by censoring it.

## 6. Residual risks and mitigation paths

| Residual risk | Mitigation in this prototype | Future work |
|---|---|---|
| Two detectors collude | None — assumption | Diverse independent operators, staking/slashing, external audit |
| Evidence deleted or unavailable | Fail-closed verifier | Content-addressed storage (IPFS), archival replicas |
| Public-ledger hash dictionary attacks | Local testbed only; no public deployment | Salted/keyed commitments, off-chain evidence with access control |
| Correlated detector errors | Reported honestly (quorum F1 0.9943 < LightGBM 0.9969); failure fixture kept | More diverse model families, calibration, temporal evaluation |
| Local node is not decentralised | Explicitly scoped; no public-network claims | Multi-node/local L2 testbed for real cost curves |
| Fixed membership cannot evolve | Documented limitation; no admin also removes a central takeover path | Governance design with Sybil resistance, explicitly out of scope |
