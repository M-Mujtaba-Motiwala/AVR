# PLAN.md — Blockchain-Integrated Malware Detection Systems

**Project:** AVR — a quorum-attested, evidence-anchored verdict registry for static-malware detector outputs  
**Project root:** `E:\OpenCode Projects\Blockchain`  
**Team:** 3 people (Python + Solidity)  
**Deadline:** Wednesday 23 December 2026  
**Plan version:** 2.0 (4-day schedule, 19 December 2026)

> **Safety scope:** defensive detection only. This project uses pre-extracted BODMAS feature vectors and metadata. It does not download, store, generate, or execute malware binaries.

---

## 1. Recommended approach

Three lightweight static-feature detectors (LightGBM, ExtraTrees, logistic regression) classify BODMAS feature vectors off-chain. Each detector submits a verdict, confidence, model ID and a `keccak256` evidence hash to a local Hardhat/Solidity contract (`ThreatRegistry`). The contract allows only three registered detector addresses to attest once per sample and finalises a verdict when two of the three agree. Only compact verdicts, attestations and hashes go on-chain; the full evidence stays in a canonical-JSON/SQLite store and can be verified against the chain.

The evaluation has two parts: (1) detection metrics on held-out BODMAS data for each model and the 2-of-3 quorum; (2) gas, latency, throughput and storage compared with an otherwise identical centralized SQLite registry, plus scripted tamper experiments. The contribution is tamper-evident, quorum-enforced provenance at a measured cost, not better classification accuracy. A GPU is not required.

### Candidate architectures considered

| Architecture | Feasibility in 4 days | Novelty | Demo-ability | Risk | Decision |
|---|---|---|---|---|---|
| **A. Quorum-attested verdict registry** | High | Modest, defensible design + evaluation | Excellent | Low–medium | **Selected** |
| B. Staked detector marketplace | Low | High | Medium | High (oracle/economics) | Deferred |
| C. Federated model-update audit trail | Low–medium | High | Weak for a 10-min detection demo | High (scope) | Deferred |
| D. On-chain hash blacklist | High | Low | Easy | Low but weak contribution | Rejected |

---

## 2. Problem, research questions, contributions

### Problem statement

Malware detectors publish labels that downstream users rely on, but the publication layer is usually a trusted central database. A central operator can silently alter a verdict or its evidence, unapproved parties may write to it if access control fails, and one faulty or malicious detector can assert a label without corroboration. Storing full feature vectors on-chain is impractical. This project asks whether a small smart-contract registry can give independent detectors a shared, tamper-evident way to publish verdicts and evidence commitments with enforced quorum, and what that costs.

### Research questions

- **RQ1 (detection):** How well do three heterogeneous static-feature classifiers, and a 2-of-3 majority quorum of them, perform on held-out BODMAS data (accuracy, precision, recall, F1, false positive rate)?
- **RQ2 (integrity):** Does on-chain anchoring with contract-enforced quorum give tamper-evidence and reject unauthorised, duplicate, or faulty attestations that a centralized registry accepts silently?
- **RQ3 (cost):** What are the gas, latency, throughput and storage overheads compared with an otherwise identical centralized registry?

### Contributions

1. A minimal contract + off-chain design for quorum-attested verdicts with per-detector evidence hashes.
2. A reproducible BODMAS evaluation of three detectors and their majority quorum.
3. A systems evaluation (gas, latency, throughput, storage) and a tamper experiment table against a centralized baseline.
4. Open-source code, a sub-10-minute demo, a report and a discussion of when blockchain is and is not justified.

---

## 3. System architecture

### 3.1 Components

| # | Component | Responsibility |
|---|---|---|
| 1 | Data layer | BODMAS `bodmas.npz` + metadata, validated and split; raw data and model artifacts stay out of git. |
| 2 | Detector ensemble | LightGBM, ExtraTrees, logistic regression; fixed model IDs and validation-tuned thresholds; inference off-chain. |
| 3 | Evidence builder | Canonical JSON evidence record per (sample, detector); exact bytes stored off-chain; `keccak256` evidence hash indexed in SQLite. |
| 4 | Attestation orchestrator | Sends one `attest` transaction per detector from three separate local Hardhat accounts; collects receipts, tx hashes and events. |
| 5 | `ThreatRegistry` contract | Fixed three-detector set from constructor; one attestation per detector per sample; validates inputs; 2-of-3 finalisation; events; views; no owner. |
| 6 | Consumer + verifier | Reads on-chain verdict; recomputes evidence hashes and compares with on-chain `evidenceHash`; compares off-chain summary with on-chain verdict; fails closed. |
| 7 | Dashboard | Streamlit app: Detect & Attest, Audit & Tamper, Evaluation (optional/static). Runs locally offline. |
| 8 | Evaluation harness | ML metrics/plots; benchmark both registries; outputs CSV/JSON consumed by report and dashboard. |
| 9 | Centralized baseline | Same models and evidence; single writer to SQLite; no independent anchor; used for cost and tamper comparison. |

### 3.2 Data flow

1. **Offline preparation:** validate BODMAS vectors `(134435, 2381)` and labels `{0,1}`, unique SHA-256 metadata; make stratified 70/10/20 split (seed 42).
2. **Offline training:** fit the three detectors on train, tune thresholds on validation (maximise F1 subject to FPR ≤ 1%, fallback max F1), save models/thresholds/metadata. Test data is not touched until thresholds are frozen.
3. **Analyse (live):** user selects a held-out sample. The backend loads its 2,381-feature vector (no binary), runs all three models, applies thresholds, yields verdict, probability basis points and confidence basis points.
4. **Evidence:** for each detector, write canonical JSON with schema version, sample SHA-256, detector ID, model ID/version, probability bps, threshold bps, verdict, confidence bps, feature row index and timestamp. Store exact bytes; `evidenceHash = keccak256(file bytes)`; index in SQLite.
5. **Attest:** send `attest(sampleHash, verdict, confidenceBps, modelId, evidenceHash)` from each detector's account. Contract checks registered sender, one attestation per sample, `verdict ∈ {0,1}`, `confidenceBps ≤ 10000`, non-zero hashes/model ID; stores attestation and emits `AttestationSubmitted`.
6. **Finalise:** when two attestations share a verdict, contract stores that verdict and `finalizedAt`, emits `VerdictFinalized`. Later attestations from remaining detectors are stored/emitted for audit but cannot change the final verdict. A 1–1 split with no third vote stays unfinalised.
7. **Consume/verify:** consumer reads on-chain verdict. Verifier recomputes each evidence file's hash and compares to on-chain `evidenceHash`, checks off-chain summary against on-chain verdict, and flags any mismatch, missing or added record.
8. **Baseline:** same samples through centralized registry; direct SQLite edit makes the service serve the altered verdict undetected.

### 3.3 On-chain vs off-chain

| Data | Location | Why |
|---|---|---|
| Sample SHA-256 (`bytes32`), per-detector verdict, confidenceBps, modelId, evidenceHash | **On-chain** | Fixed-size fields needed for audit and quorum. |
| Final verdict, vote counts, finalised timestamp, detector registry | **On-chain** | Authoritative, queryable outcome and access-control set. |
| 2,381-dim feature vector, model scores in full precision, models, thresholds, splits, ground-truth labels | **Off-chain only** | Large/potentially sensitive; storing thousands of bytes per sample on-chain is wasteful. |
| Canonical evidence JSON, SQLite index, benchmark results | **Off-chain only** | Evidence availability assumed; verifier fails closed if missing. |

Limitation: deleting off-chain evidence makes a verdict unverifiable (availability attack) although it cannot forge a new on-chain verdict. Content-addressed storage (IPFS) is future work.

### 3.4 Smart contract interface (design)

- **Constant:** `QUORUM = 2`.
- **Constructor:** accepts exactly three unique non-zero detector addresses, populates `isDetector`; no privileged role remains.
- **State:** `isDetector`, per-`(sampleHash, detector)` attestation struct (verdict, confidenceBps, modelId, evidenceHash, timestamp, exists), per-`sampleHash` verdict struct (finalized, verdict, maliciousVotes, benignVotes, finalizedAt).
- **Functions:** `attest(bytes32 sampleHash, uint8 verdict, uint16 confidenceBps, bytes32 modelId, bytes32 evidenceHash)` (registered detectors only; validation and event emission; finalise at two matching votes); `getVerdict(bytes32 sampleHash)` (view); `getAttestation(bytes32 sampleHash, address detector)` (view).
- **Events:** `AttestationSubmitted(sampleHash indexed, detector indexed, verdict, confidenceBps, modelId, evidenceHash)`; `VerdictFinalized(sampleHash indexed, verdict, timestamp)`.
- **Testing focus:** non-detector revert, duplicate revert, invalid input reverts, finalise on second matching vote, split votes wait for third, post-finalisation dissent cannot alter verdict, views return stored hashes, events correct, no owner functions.

### 3.5 Threat model

**In scope**

| Adversary / failure | Expected defence / outcome |
|---|---|
| Unauthorized account calls `attest` | Reverts; no state change. |
| One malicious/compromised registered detector submits a false verdict | One vote only; 2-of-3 finalises honest majority when the other two agree; dissent on-chain and auditable. |
| Replay/duplicate attestation | Second attestation reverts. |
| Off-chain evidence or summary tampered with | Verifier detects hash/verdict mismatch; on-chain verdict unchanged. |
| Evidence file deleted | Verifier flags missing evidence and fails closed. |
| Identity spoofing in direct transactions | `msg.sender` must be the registered detector address. |

**Out of scope**

- Collusion/compromise of ≥2 of 3 detectors; detector key theft, host compromise, key management.
- Chain-level attacks: 51%/reorg, eclipse, censorship, DoS, node compromise. Hardhat local is a single-node testbed, not a decentralised deployment.
- Compiler/supply-chain attacks beyond pinning versions and minimising the contract.
- Sybil onboarding or governance of detector membership (membership fixed at deploy).
- ML evasion/adversarial perturbations, concept drift, zero-days.
- Privacy of sample hashes (dictionary attacks on a public ledger); salted commitments future work.
- Malware acquisition/storage/execution/dynamic analysis.
- Off-chain storage availability beyond local files.

**Trust assumptions:** three configured local accounts and the local chain behave as configured; at least two detectors honest; keccak256 collision-resistant; BODMAS labels treated as ground truth despite label noise.

---

## 4. Blockchain choice and non-blockchain comparison

**Choice:** Hardhat 3.25.x local simulated network (chain ID 31337), Solidity 0.8.39, Node 22.13+, ethers 6.x for contract tests, web3.py 8.0.0 for Python.

**Rationale:** free, deterministic, offline-friendly live demo; real EVM/Solidity semantics, receipts, gas, events; same contract can later target Sepolia. Alternatives rejected: Sepolia (faucet/network flakiness, no benefit here), Hyperledger Fabric (Go/JS chaincode, setup cost), Foundry/Anvil (duplicate toolchain), Ganache (deprecated). Solidity 0.9.0 (8 Dec 2026) deliberately avoided because it is days old and this contract needs none of its changes.

**Honest limitation:** a local single-node chain does not demonstrate real decentralisation or reorg resistance. Claims are limited to contract-enforced rules, tamper-evidence relative to off-chain records, and measured local overhead.

### Baselines

1. **Single best detector (no quorum/registry):** measures detection-only performance; quorum may be slightly below the best single model and will be reported honestly either way.
2. **Centralized registry (same detectors, same quorum, SQLite, one trusted writer):** isolates the ledger effect; detection metrics and inference identical by construction.

| Property | Centralized registry | AVR on-chain registry |
|---|---|---|
| Who can write | Single admin/service | Only three registered detector addresses |
| Final verdict rule | Service code, operator-changeable | Fixed 2-of-3 enforced by contract |
| Silent alteration of recorded verdict | Possible, undetectable to client | On-chain outcome fixed; off-chain edits detected by hash mismatch |
| Audit trail | Mutable rows | Append-only attestation/finalisation events and stored rows |
| Unauthorized write | Prevented only by service auth | Reverts at contract |
| Cost | Sub-ms local writes, no gas | Gas + local confirmation latency + contract storage |
| Trust required | Operator | Majority of detectors honest; chain replication assumed |

**Conclusion to defend:** blockchain is justified when independent detector operators and consumers need a shared, non-repudiable, tamper-evident record with enforced quorum and no single trusted administrator. For one trusted organisation a signed append-only database is cheaper; this project quantifies the overhead of the stronger property and does not claim accuracy improvement.

---

## 5. Detection method

### Dataset options (verified 19 Dec 2026)

| Dataset | Size / shape | Access and licensing | Role |
|---|---|---|---|
| **BODMAS** (Yang et al., 2021) | 134,435 samples (77,142 benign, 57,293 malicious); 2,381-dim static PE features; metadata SHA-256/timestamp/family; features ~250 MB, metadata ~12 MB | Official page: feature vectors and metadata open to everyone; binaries need email agreement (not needed). Official repo BSD-2-Clause. Mirrors may state different terms. | **Primary**; downloaded from official Google Drive link, features/metadata only. |
| EMBER 2018 | ~1M PE files; 2,381-dim v2 features | Data files MIT per repo `LICENSE.txt`; code AGPL-3.0; larger download. | Fallback only. |
| EMBER2024 | 3.2M+ files, six formats; 2,568-dim v3; Win64 train ~5.85 GB, full ~24 GB | Apache-2.0 (Hugging Face). | Out of scope for 4-day MVP; future work. |

**Usage rules:** only `bodmas.npz`, `bodmas_metadata.csv` (and optional category file); never the binaries archive; keep raw data in gitignored `data/raw/`; non-commercial coursework; cite BODMAS.

### Features, split, thresholds

- Input: 2,381 static features per sample (EMBER-format v2: byte histogram, byte-entropy histogram, string stats, PE header/file info, sections, imports/exports). Labels `0 = benign`, `1 = malicious`; metadata hashes used as sample IDs; labels never on-chain.
- Split: stratified 70% train / 10% validation / 20% test, seed 42 (~94.1k / 13.4k / 26.9k). Save indices.
- Thresholds: per detector on validation, maximise F1 subject to FPR ≤ 1%; if infeasible use max F1 and record achieved FPR. Freeze before touching test.
- Confidence: `confidenceBps = round(probability of predicted class × 10000)`; derived from raw scores, not claimed calibrated.
- Quorum evaluation on test: malicious if ≥2 of 3 detector verdicts malicious.

### Models

| Detector | Model ID example | Role | Starter configuration |
|---|---|---|---|
| D1 | `lightgbm-v1` | Strong tabular baseline | LightGBM binary; learning rate ~0.05, num_leaves ~63, up to 1000 trees with early stopping on validation. |
| D2 | `extratrees-v1` | Non-boosted tree diversity | ExtraTreesClassifier, 100–200 trees, `n_jobs=-1`, `max_features="sqrt"`, seed 42. |
| D3 | `logreg-v1` | Linear diversity | StandardScaler + LogisticRegression, optionally top-300 LightGBM-importance features if full training is slow. |

No deep learning; CPU-only. Metrics: accuracy, precision, recall, specificity, F1, FPR `FP/(FP+TN)`, ROC-AUC, PR-AUC, confusion matrices, sample counts; write `experiments/results/ml_metrics.json`, CSV and figures generated from JSON.

---

## 6. Evaluation methodology

### 6.1 Systems benchmark

| Metric | Definition |
|---|---|
| Gas per attestation | `gasUsed` from receipt; report by position (first, second finalising, third) and aggregate mean/median/min/max. |
| Gas per sample | Sum of three attestation transactions; illustrative cost at hypothetical gas price is clearly labelled. |
| Confirmation latency | Wall-clock send → receipt; median/p95; ledger latency separated from common ML inference. |
| Time-to-verdict | First attestation send → finalised receipt; median/p95. |
| Throughput | Samples fully attested + finalised per second, sequential loop. |
| Query latency | `getVerdict` call vs SQLite lookup; median/p95. |
| Storage | On-chain fixed-size bytes per sample vs off-chain evidence JSON mean/median size. |

Protocol: default **N = 50** deterministic held-out test samples (floor 20), same order for both registries, Hardhat automine; report environment details. No public-chain latency/fee claims.

### 6.2 Security experiments

| ID | Scenario | On-chain expected | Centralized expected |
|---|---|---|---|
| T1 | Unregistered account calls `attest` | Reverts; no state change | N/A |
| T2 | Registered detector attests twice | Second reverts | N/A |
| T3 | Edit stored evidence JSON after attestation | Verifier flags keccak mismatch vs on-chain `evidenceHash` | Editing SQLite verdict is served undetected |
| T4 | Edit off-chain SQLite summary verdict | Verifier flags mismatch with on-chain verdict | Same as T3 |
| T5 | Delete an evidence file | Verifier flags missing evidence, fails closed | No independent check |
| T6 | One detector lies, other two honest | 2-of-3 finalises honest verdict; dissent stored | Admin can write false verdict |
| T7 | One detector offline, remaining two split 1–1 | No verdict finalised (availability/safety tradeoff) | Baseline would still return admin-written verdict |

---

## 7. Four-day milestone plan (Sat 19 – Wed 23 Dec 2026)

**Build window:** Sat 19 – Tue 22; **Wednesday 23 is submission/buffer only.** Package ready Tue 22:00.

| Role | Owner | Focus |
|---|---|---|
| A — ML & evaluation | Team member A | Data, splits, models, thresholds, test metrics, ML figures, model card, ML report sections. |
| B — Contract & chain | Team member B | Contract, Hardhat tests, deploy, Python chain client, gas/latency measurement, security checks, chain report sections. |
| C — Integration, UI & systems eval | Team member C | Evidence/hashing, verifier, centralized baseline, Streamlit, benchmark harness, demo scripts, report assembly. |

| Date | Track A | Track B | Track C | Checkpoint |
|---|---|---|---|---|
| **Sat 19** | Validate BODMAS download, shapes/labels/hashes; 70/10/20 split; start LightGBM. | Scaffold Hardhat 3; write contract; core tests (constructor, attest, reverts, 2-of-3 finalisation, views/events). | Env pins; evidence canonical JSON + keccak helper; Python/Node parity test; freeze interfaces; SQLite/evidence store; Streamlit skeleton. | **22:00:** data valid + split; contract compiles/core tests green; hash parity; at least LightGBM started. |
| **Sun 20** | Finish 3 models; tune and freeze thresholds; one-shot test metrics; demo fixtures. | Full contract tests; deploy script + `deployments/localhost.json`; Python client; 3 attestations finalise. | Analyse service + evidence; on-chain register; verifier; Streamlit Detect & Attest; centralized baseline CLI. | **22:00 Checkpoint 1:** one sample flows selector → 3 verdicts → evidence → 3 attestations → final verdict → verification in Streamlit. **Feature freeze.** |
| **Mon 21** | Final ML metrics JSON/CSV + figures; model card; draft ML sections. | Contract frozen noon (blocking bugs only); gas measurement; benchmark instrumentation; T1/T2/T6/T7 checks. | Tamper script; baseline undetected tamper demo; N=50 benchmark both modes; finish Audit & Tamper; draft design/eval sections. | **22:00 MVP complete.** Code freeze except blocking fixes. |
| **Tue 22** | Verify numbers; final tables/figures; finalise sections; Q&A notes. | Final benchmark support; freeze artifacts. | Clean-state final run; record backup demo video/screenshots; assemble report PDF + slides; rehearsal #1. | **14:00 code freeze/repo tag. 22:00 package ready** (report, slides, video, repo, README). |
| **Wed 23** | Final proofread only. | Nothing unless blocking. | Submit; optional rehearsal #2. | Deadline met. |

### MVP cut line

1. D1/D2/D3 trained; validation thresholds frozen; test metrics (accuracy, precision, recall, F1, FPR, AUC) for each model and majority quorum.
2. `ThreatRegistry.sol` with fixed 3 detectors, 2-of-3 finalisation, evidence hashes, events, views; full Hardhat tests passing.
3. End-to-end flow for held-out samples: live detection → 3 attestations → final verdict, visible tx hashes/events.
4. Verifier detects evidence/summary tamper; unauthorised and duplicate attestations revert; rogue-detector quorum scenario works.
5. Centralized baseline and benchmark table (gas, latency, throughput, storage) for ≥20 samples (target 50), plus tamper comparison.
6. Streamlit dashboard, report, slides, backup video, submission package ready Tuesday 22:00.

### Kill switches

- **Sat evening:** if BODMAS unavailable/invalid → switch to EMBER2018 immediately.
- **Mon 12:00:** if benchmark/baseline not working → baseline CLI-only, benchmark N=20, drop Evaluation tab; if Streamlit unstable → minimal Detect & Attest screen, other demos via script/recorded output.
- **Mon 22:00 onward:** no new features/refactors; only blocking fixes.

### Stretch goals (all deferred; do not start before package is ready)

FastAPI/Docker; temporal-split evaluation; bootstrap CIs/calibration; unanimity sensitivity; dynamic membership/governance; staking/slashing; EMBER2024 subset; IPFS; Sepolia deployment.

---

## 8. Repository structure and stack

```
Blockchain/
├─ PLAN.md, README.md, requirements.txt, requirements.lock.txt, .gitignore
├─ chain/                     # Hardhat 3 project
│  ├─ contracts/ThreatRegistry.sol
│  ├─ test/ThreatRegistry.test.ts
│  ├─ scripts/deploy.ts
│  ├─ hardhat.config.ts, package.json, package-lock.json
├─ app/                       # Python package
│  ├─ config.py, data.py, ml.py, evidence.py, verify.py
│  ├─ chain.py, registry_onchain.py, registry_central.py, service.py
├─ ui/streamlit_app.py
├─ scripts/                   # setup_data, make_splits, train_models, evaluate_ml,
│                             # make_fixtures, run_e2e, reset_demo, tamper_demo,
│                             # benchmark_systems, make_figures, run_all
├─ data/raw/ (ignored), data/processed/ (ignored), data/fixtures/demo_samples.json
├─ models/ (ignored artifacts) + models/model_card.md
├─ offchain/ (ignored runtime SQLite + evidence JSON)
├─ deployments/localhost.json (ignored generated config)
├─ experiments/results/, experiments/figures/
├─ tests/                     # pytest
└─ docs/                      # interfaces.md, threat_model.md, data_card.md, demo_script.md,
                              # report/, slides/
```

**Stack (verified 19 Dec 2026):** Python 3.13 in `.venv`; numpy, pandas, scikit-learn, lightgbm, joblib, matplotlib, plotly, streamlit, pytest, gdown; **web3.py 8.0.0**; Node 22.14; **Hardhat 3.25.0** (ESM TypeScript); **Solidity 0.8.39**; `@nomicfoundation/hardhat-toolbox-mocha-ethers` (ethers 6.x). No GPU/CUDA dependency. Hardhat default accounts #0 deployer, #1–#3 detectors, #4 unauthorised demo account; test keys only.

---

## 9. Top risks and mitigations

| # | Risk | Likelihood / impact | Mitigation | Trigger |
|---|---|---|---|---|
| R1 | Time/scope overrun | High / High | 4-day schedule; all stretch cut; Monday noon kill switches; Tuesday 14:00 code freeze; package ready Tue 22:00. | End of Sun checkpoint missed → cut immediately. |
| R2 | BODMAS download/access friction | Medium / Medium | Download Day 1 morning; validate; EMBER2018 fallback; features/metadata only. | No valid files by Sat evening. |
| R3 | Training too slow/memory heavy | Medium / Medium | CPU-friendly models; float32; LightGBM first; reduce ExtraTrees; top-300 features for logreg; time-box. | Model fit unexpectedly long or RAM pressure. |
| R4 | Hardhat 3 / Solidity / web3.py drift | Medium / Medium | Pin versions; use Hardhat 3 init template; solc 0.8.39 not 0.9.0; lockfiles; smoke test early. | Install/compile/API mismatch. |
| R5 | Evidence hash mismatch | Medium / Medium | Integer-only canonical schema, sorted keys, compact separators; store exact bytes; verify bytes; Python/Node parity test. | Parity test/clean verification fails. |
| R6 | Live demo failure | Medium / High | Reset script, pre-warm node/deploy, deterministic fixtures, offline operation, backup MP4 + screenshots, rehearsal. | Reset unreliable or rehearsal > 8:30. |
| R7 | Quorum below best single model | Medium / Medium | Validation-only tuning; report all results honestly; frame contribution as integrity/cost; error analysis. | Quorum F1 notably lower on validation. |
| R8 | Overclaiming blockchain properties | High / High | Scope claims to contract-enforced rules and tamper-evidence; explicit limitations; no "unhackable/immutable forever" language. | Slides/draft make absolute security claims. |
| R9 | Safety incident (malware binaries) | Low / High | Only feature npz + metadata; never open binaries archive; gitignore data/raw; scan tracked files before submission; no execution. | Any binary/archive path appears. |
| R10 | Data licence ambiguity | Low–Med / Medium | Official access, non-commercial coursework, citation, no redistribution; EMBER2018/2024 fallback if required. | Instructor requires permissive data licence. |
| R11 | Team integration collisions | Medium / Medium | One owner per module; interfaces frozen Day 1; small daily merges. | Same file edited by two people. |
| R12 | Windows environment friction | Medium / Low–Med | Cross-platform Python scripts; pathlib; explicit two-terminal run; avoid Makefile-only flow. | Documented commands fail on Windows. |
| R13 | Correlated model errors | Medium / Medium | Heterogeneous model families; report carefully; no claim quorum improves accuracy. | All models make similar errors. |

---

## 10. Report outline and demo script

### Report outline

**Title:** *AVR: A Quorum-Attested, Evidence-Anchored Verdict Registry for Blockchain-Integrated Malware Detection*

1. Abstract (from results files only)
2. Introduction — trust problem, research questions, contributions, scope
3. Background and related work — EMBER/BODMAS/EMBER2024; static malware detection; blockchain CTI/IDS work; gap
4. Problem statement and threat model
5. System design — architecture and data flow; evidence schema/canonicalisation; on/off-chain split; contract state/functions/events; candidates and chain choices
6. Detection methodology — dataset, split, features, models, threshold protocol, metrics, quorum
7. Evaluation methodology — RQ→experiment map; ML metrics; benchmark definitions; centralized baseline; T1–T7; environment
8. Results — ML tables/confusion matrices; gas/latency/throughput/storage; tamper table; figures; exact N/seed/environment
9. Discussion — RQ answers; when blockchain is worth its cost; correlated errors; availability/safety trade-off; limitations
10. Conclusion and future work
11. References
12. Appendix — reproduction commands, contract interface, extra tables, team contributions, safety statement, AI-tool-use disclosure if required.

### Live demo script (target 8:30, cap 10:00)

| Time | Segment | Content |
|---|---|---|
| 0:00–0:30 | Problem | Trusted registries, single-detector risk, on-chain storage limits. |
| 0:30–1:15 | Architecture | 3 detectors → evidence hashes → 3 attestations → 2-of-3 contract → verifier. |
| 1:15–2:00 | Detection results | D1/D2/D3 + quorum test table; FPR and F1 stated honestly. |
| 2:00–4:00 | Demo 1 | Select held-out malicious sample → 3 detector results → attest → 3 tx hashes/events → final verdict. |
| 4:00–6:00 | Demo 2 | Tamper off-chain evidence/summary → verifier flags mismatch; centralized baseline serves tampered value; unauthorized attest reverts; rogue detector outvoted 2-of-3. |
| 6:00–7:15 | Cost results | Gas, median/p95 latency, throughput, storage; local-devnet caveat. |
| 7:15–8:15 | Discussion | Why blockchain only under multi-party trust; overhead real; local chain limits; out of scope. |
| 8:15–8:30 | Conclusion/Q&A | One-sentence takeaway. |

**Backup:** reset/deploy script, deterministic fixtures, recorded MP4, screenshots, results files open in another window.

---

## 11. Sources consulted (19 December 2026)

- BODMAS official page: https://whyisyoung.github.io/BODMAS/ (counts, shapes, download, citation)
- BODMAS repository/licence: https://github.com/whyisyoung/BODMAS (BSD-2-Clause)
- Yang et al., "BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware," IEEE SPW 2021, DOI 10.1109/SPW53761.2021.00020
- EMBER repo/licence: https://github.com/elastic/ember (data MIT, code AGPL-3.0); Anderson & Roth, arXiv:1804.04637
- EMBER2024: https://github.com/FutureComputing4AI/EMBER2024 ; https://huggingface.co/datasets/joyce8/EMBER2024 (Apache-2.0); arXiv:2506.05074 (KDD 2025)
- Hardhat 3: https://hardhat.org/docs/getting-started ; release 3.25.0 (9 Dec 2026)
- Solidity releases: 0.8.39 (19 Nov 2026), 0.9.0 (8 Dec 2026) at https://www.soliditylang.org/blog/
- web3.py 8.0.0: https://pypi.org/project/web3/8.0.0/
- Related work starting points: "Cyber Threat Intelligence on Blockchain: A Systematic Literature Review," Computers 2024, 13(3), 60, https://www.mdpi.com/2073-431X/13/3/60 ; Chatziamanetoglou & Rantos, Proof-of-Quality CTI sharing, Security and Communication Networks 2023, https://onlinelibrary.wiley.com/doi/10.1155/2023/3303122

---

## 12. Status log

- [x] Plan approved; BODMAS features/metadata downloaded (official Google Drive); Python environment installed.
- [x] Hardhat project + contract + tests — `chain/contracts/ThreatRegistry.sol`, `chain/test/ThreatRegistry.test.ts`, 12 passing Mocha tests.
- [x] Data validation, split, training, evaluation — canonical IDs for all 134,435 rows, 70/10/20 stratified split seed 42 (94,104 / 13,443 / 26,888), thresholds tuned on validation only and frozen at 0.430 / 0.506 / 0.825; one-shot held-out test metrics in `experiments/results/ml_metrics.*`, error overlap in `error_analysis.json`.
- [x] Evidence/verifier/centralized baseline — `app/evidence.py`, `app/verify.py`, `app/registry_central.py`, `app/service.py`; tamper/restore/probes and centralized override in `scripts/tamper_demo.py`; 7/7 security checks in `experiments/results/security_checks.*`.
- [x] Streamlit dashboard — `ui/streamlit_app.py` (Detect & Attest | Audit & Tamper | Evaluation), exercised live against local Hardhat in the backup video.
- [x] Benchmarks, tamper results, figures — N = 50 paired on-chain vs SQLite benchmark in `experiments/results/benchmark.*`; figures and `error_analysis.json` from `scripts/make_figures.py` in `experiments/figures/`.
- [x] Report, slides, demo script, backup video — 21-page `docs/report/report.pdf`; 15-slide `docs/slides/AVR_slides.pptx` + `.pdf` with outline/notes in `docs/slides/slides.md`; `docs/demo_script.md`; captioned 3:21 `docs/demo/AVR_backup_demo.mp4` + 15 stills + `docs/demo/storyboard.md`.
- [x] Supporting documentation — `README.md`, `docs/interfaces.md`, `docs/data_card.md`, `docs/evaluation.md`, `docs/threat_model.md`, `models/model_card.md`; 40 Python tests pass.
- [x] Stretch goals — deliberately deferred (none started): staking/governance, dynamic membership, public testnet/Sepolia, deep learning, API/Docker service, content-addressed evidence, temporal/cross-dataset evaluation, key management.

**Completion status:** all planned MVP deliverables are built and verified. Final package assembly, team-name/disclosure edits and submission remain for Tuesday 22 December 2026.
