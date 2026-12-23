# AVR: A Quorum-Attested, Evidence-Anchored Verdict Registry for Blockchain-Integrated Malware Detection

**Course:** Blockchain Technology — Semester Project  
**Team:** [Team Member A] · [Team Member B] · [Team Member C]  
**Date:** 19 December 2026  
**Artifact:** source code, tests, evaluation results, slides and demo video in this repository

---

## Abstract

Machine-learning malware detectors typically publish verdicts through a single trusted registry. That registry can silently alter a label or its supporting evidence, may accept writes from an unauthorised component, and lets one faulty detector assert a verdict without corroboration. We present **AVR**, a quorum-attested, evidence-anchored verdict registry that separates heavy off-chain detection from a minimal on-chain publication layer. Three heterogeneous static-feature detectors—LightGBM, ExtraTrees and logistic regression—classify pre-extracted BODMAS feature vectors off-chain. Each writes a canonical JSON evidence record and submits one attestation containing the verdict, confidence, model identifier and a `keccak256` commitment to the evidence bytes. A 150-line Solidity contract, `ThreatRegistry`, fixes its three detector addresses at deployment, has no owner, accepts exactly one attestation per detector per sample and finalises a verdict when two of three detectors agree; later dissent is stored and emitted for audit. A fail-closed verifier recomputes evidence hashes and compares off-chain summaries and indexes with the chain. On a stratified held-out BODMAS test split (26,888 samples), the best single detector (LightGBM) achieves F1 0.9969 and the 2-of-3 quorum 0.9943—the quorum is slightly worse, with correlated errors concentrated on samples where the weaker detectors outvote LightGBM. In a 50-sample local Hardhat benchmark, on-chain attestation costs a mean of 396,423 gas per sample and a median time-to-verdict of 31.2 ms, versus 0 gas and 4.4 ms for an otherwise identical centralized SQLite registry (7.0× lower latency overhead for the baseline; 11.4× higher sequential throughput). Scripted checks T1–T7 confirm that unauthorised and duplicate attestations revert unchanged, edits or deletion of off-chain evidence are detected, a lying detector is outvoted with its dissent preserved, and a 1–1 split stays unfinalised. The contribution is not accuracy: it is contract-enforced, tamper-evident quorum provenance at a measured cost, together with an explicit account of when that stronger trust property is worth paying for.

**Keywords:** malware detection; static PE features; BODMAS; blockchain; smart contracts; quorum; provenance; tamper-evidence; reproducible evaluation

---

## 1. Introduction

Machine-learning detectors for portable executable (PE) malware have become accurate on benchmark datasets [1], [2]. In a deployment, a detector's verdict is usually stored in a service-controlled database and consumed by downstream systems. The classifier is only one link in a longer trust chain: a downstream user must also trust that the verdict was produced by an authorised detector, that it has not been silently altered since publication, that a single compromised detector did not assert it alone, and that the evidence shown to justify it is the same evidence the detector originally committed to. A central registry operator can change a served label or rewrite summary rows without leaving a verifiable inconsistency. A single compromised or faulty detector can publish an unsupported verdict. Storing full feature vectors and model artefacts on a public ledger to solve this is infeasible and misdirected: they are large, potentially sensitive and change frequently, whereas the trust-critical payload is compact.

Blockchains provide a shared, append-only record whose rules are enforced by code rather than by an administrator. Applying that property to malware-detector outputs is the subject of this project. The design question is deliberately narrow: *can a small smart-contract registry give independent detectors a shared, tamper-evident way to publish verdicts and evidence commitments with an enforced quorum, and what does that cost?* We build, test and evaluate a complete prototype called **AVR** (*Attested Verdict Registry*), and we report negative or unflattering results where they occur.

### 1.1 Research questions

- **RQ1 (detection).** How well do three heterogeneous static-feature classifiers, and a 2-of-3 majority quorum of them, perform on held-out BODMAS data in terms of accuracy, precision, recall, F1 and false positive rate (FPR)?
- **RQ2 (integrity).** Does on-chain anchoring with contract-enforced quorum provide tamper-evidence and reject unauthorised, duplicate or faulty attestations that a centralized registry accepts silently?
- **RQ3 (cost).** What are the gas, latency, throughput and storage overheads compared with an otherwise identical centralized SQLite registry?

### 1.2 Contributions

1. A minimal, ownerless Solidity contract and a full off-chain design for quorum-attested detector verdicts with per-detector evidence hashes (Section 5).
2. A reproducible BODMAS evaluation of three heterogeneous detectors and their 2-of-3 majority quorum, tuned on validation only and evaluated once on a held-out test split, including an honest analysis of correlated errors (Section 8.1).
3. A paired systems benchmark of the on-chain registry against a centralized SQLite baseline with the same detectors and evidence, measuring gas, confirmation latency, time-to-verdict, throughput, query latency and storage (Section 8.2).
4. Scripted tamper and misuse experiments T1–T7 with an adversarial one-detector-lies scenario and an offline-detector split scenario (Section 8.3).
5. A working Streamlit dashboard, 12 contract tests, 40 Python tests, report, slides and a backup demo video. All headline numbers are generated from saved artifacts by scripts in the repository.

### 1.3 Scope and safety

The project is defensive detection only. It uses the pre-extracted static feature vectors and metadata of the BODMAS dataset [1]; it never downloads, stores, generates, unpacks or executes malware binaries. Raw data, trained model artifacts and runtime ledger state are excluded from version control and are not redistributed. Out of scope are deep learning and GPU methods, public-chain deployment (Sepolia or mainnet), FastAPI/Docker services, staking, governance or dynamic detector membership, content-addressed evidence storage, adversarial-ML robustness and chain-level consensus attacks. The local Hardhat node is a testbed for contract semantics, gas and latency—not a demonstration of decentralisation.

---

## 2. Background and related work

### 2.1 Static PE malware detection datasets

Static PE detection extracts features from a file without executing it: byte histograms, byte-entropy statistics, string statistics, PE header and section properties, and import/export tables. EMBER [2] released a standard 2,381-dimensional vector representation and a large labelled corpus. BODMAS [1] extended this line with 134,435 PE samples collected over time (77,142 benign, 57,293 malicious across 582 families) and provides the same 2,381 static features together with timestamps and family metadata, while gating the binaries behind a separate agreement. EMBER2024 [3] scales the representation and dataset further. For this project BODMAS is attractive because the feature vectors and metadata are openly downloadable and the binary archive is unnecessary: the entire pipeline can be run safely and offline once the feature file is present. The datasets are research benchmarks, not guarantees of operational performance; random-split scores on static features are typically high and do not measure robustness to concept drift or evasion.

### 2.2 Blockchain for threat intelligence and detector accountability

Survey work on blockchain-based cyber threat intelligence (CTI) sharing (e.g., [4]) catalogues designs that use distributed ledgers for tamper-resistant storage, audit trails and trust management among organisations. Proof-of-quality and reputation mechanisms for CTI sharing have also been proposed (e.g., [5]). These systems often address indicator sharing, reputation, access control or incentivisation, and typically assume a broader platform and governance layer. Our scope is deliberately smaller and more testable: a compact registry that anchors the outputs of a fixed set of detectors and enforces a majority rule in EVM bytecode, with a paired measurement of what that costs relative to a centralized database. Rather than proposing a new consensus mechanism, we use the EVM as a transparent rule-enforcement and commitment layer, and we treat the local Hardhat network [6] as a development and measurement environment in the same lineage as Ethereum [7] tooling. The question of *when* the blockchain property earns its overhead is treated as a first-class result rather than assumed.

### 2.3 Gap addressed

Existing detector evaluations report classifier metrics; existing blockchain CTI proposals report architectures. What is less common is a small, reproducible, end-to-end artefact that (i) fixes the on-/off-chain boundary around evidence commitments, (ii) enforces quorum membership in an ownerless contract, (iii) checks that the verifier fails closed when off-chain data is tampered with or removed, and (iv) reports the detection, cost and security outcomes together—including the case where the quorum does not beat the best single model. AVR is a defensible instance of that artefact.

---

## 3. Problem statement and threat model

### 3.1 Setting

Three detector operators each run a classifier on the same static feature vector for a sample. They want to publish a verdict that consumers can rely on without trusting a single administrator. Consumers need (a) an authoritative final verdict, (b) assurance that it was produced under the agreed majority rule by registered detectors, and (c) an auditable link from the verdict to the evidence each detector claimed. Large artefacts (features, probabilities in full precision, evidence JSON files, models) should remain off-chain.

### 3.2 Trust assumptions

- The three configured detector accounts and the local chain behave as configured. The testbed is a single Hardhat node.
- At least two of three detectors are honest when the threat is a lying detector (T6).
- `keccak256` is collision-resistant.
- BODMAS labels are treated as ground truth despite possible label noise.
- The availability of off-chain evidence storage is assumed, not guaranteed; this is discussed as a limitation.

### 3.3 In-scope adversaries and failures

| Adversary / failure | Expected defence / outcome |
|---|---|
| Unauthorised account calls `attest` | Transaction reverts (`not detector`); no state change (T1). |
| Registered detector attests twice for the same sample | Second transaction reverts (`already attested`); first attestation and verdict unchanged (T2). |
| One malicious or faulty registered detector submits a false verdict | It contributes one vote; the two honest detectors finalise the majority verdict; the dissent stays on-chain for audit (T6). |
| Off-chain evidence file is edited after attestation | On-chain anchor is unchanged; verifier recomputes `keccak256(file bytes)` and flags `evidence_hash_mismatch` (T3). |
| Off-chain summary verdict is edited | On-chain verdict is unchanged; verifier flags `offchain_summary_mismatch` (T4). The centralized baseline serves the altered summary without detection. |
| Evidence file is deleted | Verifier flags `missing_evidence` and fails closed; the on-chain verdict still exists (T5). |
| Detector offline and the remaining two disagree | No verdict is finalised (1–1); the registry favours safety over liveness (T7). |
| Identity spoofing in direct transactions | `msg.sender` must be one of the registered detector addresses. |

### 3.4 Out-of-scope adversaries and failures

Collusion or compromise of two or more detectors; theft of detector keys or host compromise; chain-level attacks (majority hash power, reorgs, eclipse, censorship, denial of service, node compromise); compiler and supply-chain attacks beyond version pinning; Sybil onboarding or governance of detector membership (membership is fixed at deployment); ML evasion and adversarial feature perturbations; concept drift and zero-day malware; privacy of sample hashes on a public ledger (dictionary attacks on file hashes are possible; salted commitments are future work); malware acquisition, storage or dynamic analysis; and durable availability of off-chain evidence. The local Hardhat node in particular does **not** provide real decentralisation, replication or reorg resistance; tests of contract rules and local cost must not be read as tests of those properties.

---

## 4. Design alternatives considered

| Candidate architecture | Feasibility in four days | Novelty / defensibility | Demo-ability | Main risk | Decision |
|---|---|---|---|---|---|
| **A. Quorum-attested verdict registry (AVR)** | High | Modest but defensible design plus paired evaluation | Excellent | Low–medium | **Selected** |
| B. Staked detector marketplace | Low | High | Medium | High (oracle and mechanism design) | Deferred |
| C. Federated model-update audit trail | Low–medium | High | Weak for a short detection demo | High (scope, complexity) | Deferred |
| D. On-chain hash blacklist | High | Low | Easy | Low, but weak contribution | Rejected |

For the chain environment we chose Hardhat 3.25 with Solidity 0.8.39 on a local node (chain ID 31337) [6]. It is free, deterministic, offline-friendly for a live demo and provides real EVM semantics, receipts, gas accounting and event logs. A public testnet deployment was rejected because faucet and network flakiness add demonstration risk without changing the contract semantics, and the fee figures would require real network conditions to be meaningful. Hyperledger Fabric was rejected for setup cost and a different language stack; Foundry/Anvil would duplicate the toolchain; Ganache is deprecated. Solidity 0.9.0, released days before the build, was avoided deliberately; the contract needs none of its changes and 0.8.39 is mature.

### 4.1 Non-blockchain baselines

1. **Best single detector (no quorum or registry).** Measures detection performance of the strongest individual classifier and quantifies whether the quorum adds accuracy (it does not).
2. **Centralized SQLite registry.** Uses the same three detectors, the same evidence format and the same 2-of-3 summary rule, but a single trusted service writes all rows to a local SQLite database. This isolates the effect of the ledger from the detection pipeline and provides the cost and tamper comparison.

| Property | Centralized registry | AVR on-chain registry |
|---|---|---|
| Who can write | Single admin/service | Only the three registered detector addresses |
| Final verdict rule | Service code, operator-changeable | Fixed 2-of-3 enforced by contract |
| Silent alteration of recorded verdict | Possible; client cannot detect it | On-chain outcome fixed; off-chain edits detected by hash/summary mismatch |
| Audit trail | Mutable rows | Append-only attestation/finalisation events and stored rows |
| Unauthorised write | Prevented only by service authentication | Reverts in contract |
| Cost | Sub-millisecond local writes, no gas | Gas + local confirmation latency + contract storage |
| Trust required | Operator | Majority of detectors honest; chain assumptions |

The conclusion we defend is conditional: blockchain is justified when independent detector operators and consumers need a shared, non-repudiable, tamper-evident record with enforced quorum and no single trusted administrator. For one trusted organisation a signed append-only database is cheaper; this project quantifies the overhead of the stronger property.

---

## 5. System design

### 5.1 Architecture and data flow

The prototype consists of six components: (1) a data layer that validates BODMAS features/metadata and creates a deterministic split; (2) an off-chain detector ensemble; (3) an evidence builder that produces canonical JSON records and `keccak256` commitments; (4) an attestation orchestrator that submits one transaction from each detector account and collects receipts and events; (5) the `ThreatRegistry` contract; and (6) a consumer/verifier and Streamlit dashboard, plus a centralized baseline and benchmark/tamper harness.

The live flow for a sample is:

1. **Analyse.** Load one 2,381-dimensional float32 feature row (no binary). Run all three classifiers, producing `P(malicious)`, a rounded integer `p_malicious_bps`, the frozen threshold and its integer basis-point representation, a verdict (`p >= threshold`), and `confidence_bps = round(max(p, 1-p)·10000)`.
2. **Evidence.** For each detector write a canonical JSON file containing schema version, canonical sample ID, row index, detector ID, model ID, probability/threshold/confidence basis points, verdict, a fixed `feature_source` scope statement and `generated_at`. Store the exact bytes. `evidence_hash = "0x" + keccak256(file_bytes)`. Index the commitment and metadata in the off-chain SQLite mirror.
3. **Attest.** For each detector, call `attest(sampleHash, verdict, confidenceBps, modelId, evidenceHash)` from its registered account. The Python client estimates gas, sends the transaction, waits for the receipt and decodes `AttestationSubmitted` and `VerdictFinalized` events.
4. **Finalise.** The second attestation that agrees with an existing verdict finalises the verdict and emits `VerdictFinalized`. The third attestation is stored and emitted for audit but cannot change the final verdict. A 1–1 split with no third vote remains unfinalised.
5. **Consume and verify.** A consumer reads `getVerdict`. The verifier recomputes each evidence file's hash, checks canonical form and fields against the on-chain attestations, checks the off-chain summary and attestation index against the chain, and fails closed on any mismatch or missing file.
6. **Baseline.** The same analysis and evidence are written to the centralized SQLite registry; its summary row is what consumers are served.

### 5.2 On-chain versus off-chain data

| Data | Location | Rationale |
|---|---|---|
| Sample hash (`bytes32`), per-detector verdict, confidence basis points, `modelId`, `evidenceHash`, attestation timestamp | On-chain | Compact fields required for audit and quorum |
| Final verdict, vote tallies, finalisation timestamp, detector membership | On-chain | Authoritative, queryable outcome and access-control set |
| 2,381-dimensional feature vectors, full-precision probabilities, models, thresholds, splits, ground-truth labels | Off-chain only | Large, potentially sensitive, or not needed to verify the published claim |
| Canonical evidence JSON files, SQLite index/mirror, summaries | Off-chain only | Evidence availability is assumed; verifier fails closed when missing |

The on-chain state is 416 bytes per fully attested sample: four packed 32-byte slots per attestation (verdict/confidence/existence, `modelId`, `evidenceHash`, timestamp) and one packed slot for the sample verdict and tallies. Logs, receipts and calldata are excluded from that figure, a limitation acknowledged in Section 9.

### 5.3 Smart contract interface

`ThreatRegistry` is a single, dependency-free contract under `chain/contracts/ThreatRegistry.sol`. Its constructor takes an `address[]` and requires exactly three non-zero, unique detectors; it sets `isDetector` and `detectorCount = 3`. There is no owner, no admin, no upgrade path and no external call. `QUORUM = 2` is a constant.

`attest(bytes32 sampleHash, uint8 verdict, uint16 confidenceBps, bytes32 modelId, bytes32 evidenceHash)` validates `msg.sender` membership (`not detector`), non-zero sample/model/evidence hashes, `verdict <= 1`, `confidenceBps <= 10000`, and no prior attestation by that sender for that sample (`already attested`). It stores the attestation with `block.timestamp`, emits `AttestationSubmitted`, increments the corresponding tally, and—if the sample is not yet finalised and the tally reaches two—sets the final verdict and timestamp and emits `VerdictFinalized`. Stored rows are append-only in practice: there is no function that modifies or deletes an attestation or a finalised verdict. `getVerdict` returns `(finalized, verdict, maliciousVotes, benignVotes, finalizedAt)` and `getAttestation` returns a detector's stored record.

Two encoding conventions matter for cross-language integrity. `modelId` is `keccak256(utf8(model_id_text))` rather than an ASCII-padded value; the verifier checks `keccak256(record.model_id) == onChain.modelId`. Sample identifiers are decoded from 64-hex canonical strings to `bytes32`; seven BODMAS rows with a `VirusShare_<32 hex>` placeholder receive the domain-separated surrogate `sha256("bodmas-virusshare-id:" + raw_id)`, verified unique alongside the 134,428 SHA-256 IDs.

### 5.4 Canonical evidence and verifier

Evidence JSON is encoded with sorted keys, compact separators, ASCII output and UTF-8, with integer-only numeric fields and no trailing newline. This avoids float-formatting ambiguity between Python and JavaScript. Writing an evidence file refuses to overwrite differing bytes, and the service reuses an existing file only when it is canonical and consistent with current detections—otherwise it raises an error instructing a state reset. Without this discipline, re-running a sample with a new `generated_at` timestamp would create a file whose hash no longer matches the on-chain anchor. A regression test fixes a known record's bytes and digest, and another compares Python's digest with ethers' `keccak256(toUtf8Bytes(...))` in Node.

The verifier `verify_sample` returns `ok = true` only when no issue is found. It checks: chain reachability and contract bytecode; consistency of the on-chain tallies and finalisation with the stored attestations under the 2-of-3 rule; presence of an evidence file for every on-chain attestation; equality of the file's `keccak256` with the on-chain `evidenceHash`; canonical re-encoding; matching `sample_sha256`, `detector_id`, `verdict`, `confidence_bps` and model-ID hash; absence of unexpected files or evidence for unattested detectors; equality of the off-chain SQLite summary (`finalized`, `verdict`, tally counts, `finalized_at`) with the chain; and equality of the off-chain attestation index with on-chain records. Issue codes include `missing_evidence`, `evidence_hash_mismatch`, `non_canonical_evidence`, `evidence_field_mismatch`, `evidence_unreadable`, `unexpected_evidence`, `unattested_evidence`, `missing_offchain_summary`, `offchain_summary_mismatch`, `offchain_index_mismatch`, `quorum_rule_mismatch`, `chain_unavailable` and `chain_read_failed`. A critical semantic point: the verifier can prove that a detector's published claim matches its committed evidence; it cannot prove the detector was truthful.

### 5.5 Threat-model mapping

| Adversary / failure | Contract or verifier mechanism | Check |
|---|---|---|
| Unauthorised write | `isDetector[msg.sender]` requirement | T1 |
| Replay / duplicate | `attestation.exists` check | T2 |
| Rogue detector | 2-of-3 finalisation; dissent retained | T6 |
| Evidence editing | Evidence hash recomputation | T3 |
| Summary editing | On-chain tally/verdict fingerprint against summary | T4 |
| Evidence deletion | Fail-closed missing-file check | T5 |
| Detector offline, split vote | Finalise only at two matching votes | T7 |
| Identity spoofing | `msg.sender` is the registered account | T1 |

---

## 6. Detection methodology

### 6.1 Dataset and preprocessing

BODMAS provides 134,435 rows with 2,381 finite float32 static features and binary labels: 77,142 benign and 57,293 malicious across 582 families. Metadata columns are `sha`, `timestamp` and `family`. All 134,428 SHA-like IDs are 64-hex strings and unique; the remaining seven rows carry a `VirusShare_<32 hex>` placeholder and are benign. Validation checks in `scripts/make_splits.py` confirm shape, class counts, label set, finite features, metadata row alignment, family consistency with labels, and uniqueness of the 134,435 canonical identifiers. Raw files are fingerprint-logged and remain gitignored. No feature scaling or imputation is fitted outside the training split; the only transformation is a training-only `StandardScaler` for logistic regression on a selected feature subset.

### 6.2 Split and leakage control

We use a stratified random 70/10/20 split with seed 42: 94,104 training rows (53,999 benign, 40,105 malicious), 13,443 validation rows (7,714 / 5,729) and 26,888 test rows (15,429 / 11,459). The split is random rather than temporal: BODMAS spans time and a temporal split would better reflect concept drift, but the random split was chosen within the four-day scope and is reported as a limitation. Thresholds and model selection use training and validation only and are frozen before the test split is read by `scripts/evaluate_ml.py`. Demo and benchmark fixtures are selected from the test split by row index after evaluation and are not used for tuning.

### 6.3 Models

Three deliberately different model families provide diversity without deep learning or GPU dependencies:

- **D1 `lightgbm-v1`.** `LGBMClassifier` with 1,000 trees, learning rate 0.05, 63 leaves, feature fraction 0.8, L2 regularisation 1.0, seed 42, early stopping (patience 50) on validation binary log loss; best iteration 468. Training time 150.4 s.
- **D2 `extratrees-v1`.** `ExtraTreesClassifier` with 150 trees, `max_features="sqrt"`, `max_depth=26`, `min_samples_leaf=2`, seed 42. Training time 84.2 s.
- **D3 `logreg-v1`.** `StandardScaler` plus `LogisticRegression(C=1.0, max_iter=300, solver="lbfgs")` on the top 300 features ranked by LightGBM training gain. Training time 4.0 s. The subset was chosen to keep the linear baseline fast and to regularise a 2,381-dimensional linear model on 94k rows.

Each classifier outputs a probability; the hard verdict is `p >= threshold`.

### 6.4 Threshold rule and confidence

Thresholds are tuned on validation predictions only. Candidate thresholds combine a 1,001-point uniform grid, 501 empirical probability quantiles and a value above the maximum predicted probability (always-predict-benign). The rule is: **maximise validation F1 subject to FPR ≤ 1%; if no threshold meets the constraint, fall back to the unconstrained max-F1 threshold and record the failure.** Ties break by F1, then precision, then recall. All three detectors met the constraint: thresholds were frozen at **0.430 (LightGBM)**, **0.506 (ExtraTrees)** and **0.825 (Logistic Regression)** with validation FPRs 0.039%, 0.233% and 0.972% and validation F1 0.9978, 0.9919 and 0.9663 respectively. Because an always-predict-benign threshold has FPR 0, the fallback branch is effectively unreachable for a non-negative FPR cap; it remains implemented and unit-tested with an impossible negative cap.

`confidence_bps` is `round(max(p, 1-p)·10000)`, the probability mass assigned to the predicted class. It is derived from raw model scores and is **not claimed to be calibrated**; no Platt or isotonic scaling was fitted.

### 6.5 Quorum rule and metrics

The quorum verdict is malicious if at least two of the three hard verdicts are malicious, otherwise benign. This is the same rule the contract enforces. For ROC-AUC and PR-AUC only, the quorum score is the mean of the three probabilities. Standard metrics are computed with scikit-learn: accuracy, precision, recall/TPR, specificity, F1, FPR = FP/(FP+TN), ROC-AUC and PR-AUC, plus full confusion counts.

---

## 7. Evaluation methodology

### 7.1 Mapping research questions to experiments

| RQ | Experiment | Primary evidence |
|---|---|---|
| RQ1 | Held-out test evaluation of three detectors and 2-of-3 quorum | `ml_metrics.json/csv`, `evaluation_summary.json`, `error_analysis.json`, Figures 1–2 and 6 |
| RQ2 | Scripted security/tamper checks T1–T7 against a fresh deployment, compared with centralized behavior | `security_checks.json/md`, Table 5 |
| RQ3 | N = 50 paired systems benchmark on-chain vs centralized | `benchmark.json/md`, per-attestation/sample CSVs, Figures 3–5 |

### 7.2 Systems benchmark protocol

Fixtures are 50 held-out samples (25 benign, 25 malicious) disjoint from the demo and security fixtures, in a fixed order. Each run resets both registries, deletes tamper backups, deploys a fresh contract on the local Hardhat node (chain ID 31337, automine) and loads the models once. Detection inference and creation of canonical evidence files for all 50 samples are performed before either timed pass and are excluded from ledger numbers (≈9 s for the three models together, measured separately). The on-chain pass submits three attestations per sample sequentially and, after each receipt, mirrors the row and summary into the off-chain SQLite index. The centralized pass writes three attestation rows and finalises the summary per sample in the same order. On-chain confirmation latency is measured from transaction send to receipt, excluding gas estimation; an estimate-inclusive figure is also saved. Time-to-verdict is measured from the first attestation's send to the receipt of the transaction emitting `VerdictFinalized`; for the baseline it spans the first row write through finalisation. Throughput is N divided by the wall-clock duration of the full sequential pass. Verdict query latency is the median and p95 over 1,250 `getVerdict` `eth_call`s versus 1,250 SQLite summary `SELECT`s. Storage counts packed EVM slots (416 B/sample), incremental SQLite bytes (main + WAL after a `PRAGMA wal_checkpoint(TRUNCATE)`, minus the empty-schema size) and the shared mean evidence size. A conversion to fiat at 20 gwei and $3,000 per ETH is shown for intuition only and labelled illustrative; no public-network claim is made.

A fairness note: on this machine SQLite's default rollback journal with full fsync cost ≈90 ms per commit because of a slow external disk. The centralized baseline therefore uses one persistent connection, WAL journaling and `synchronous=NORMAL`, which reduced commits to ≈0.7 ms. This is documented in the code and results; it prevents the comparison from exaggerating the on-chain latency penalty through an unrealistic database configuration.

### 7.3 Security experiments T1–T7

`scripts/tamper_demo.py` resets both registries, deploys a fresh contract, attests the hero sample (row 95145) on-chain and in the baseline, verifies the initial state, then runs each check with before/after snapshots of on-chain verdict and attestations. Each tamper is backed up and restored so tests are independent. T6 uses a benign security fixture (row 128576) and T7 a malicious one (row 14876, family `dynamer`). All checks are scripted and produce machine-readable JSON plus a Markdown table. The script asserts the observed revert reason substring, unchanged chain snapshots, specific verifier issue codes and successful restoration.

### 7.4 Environment

Windows 10 (10.0.19045), Python 3.13.2 in a virtual environment, Node 22.14.0, Hardhat 3.25.0, Solidity 0.8.39, web3.py 8.0.0, scikit-learn/LightGBM CPU-only. The machine is a development laptop; wall-clock numbers are environment-dependent, while gas and storage for a fixed contract and fixture order are deterministic. Benchmarks were run on 18–19 December 2026 (UTC artifact timestamps 2026-12-18T20:39Z). Contract addresses embedded in result files belong to the run that produced them; each script deploys a fresh contract.

---

## 8. Results

### 8.1 Detection performance (RQ1)

Table 1 reports held-out test metrics on 26,888 samples. Figure 1 visualises the score comparison (y-axis truncated) and FPR against the 1% validation cap; Figure 2 shows confusion matrices.

**Table 1. Held-out test metrics (n = 26,888; 15,429 benign / 11,459 malicious).**

| Detector | Threshold | Accuracy | Precision | Recall | Specificity | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LightGBM | 0.430 | 0.9973 | 0.9979 | 0.9958 | 0.9984 | **0.9969** | 0.156% | 0.99987 | 0.99985 |
| ExtraTrees | 0.506 | 0.9928 | 0.9954 | 0.9876 | 0.9966 | 0.9915 | 0.337% | 0.99957 | 0.99951 |
| Logistic Regression | 0.825 | 0.9723 | 0.9874 | 0.9471 | 0.9911 | 0.9669 | 0.894% | 0.99644 | 0.99398 |
| 2-of-3 quorum | n/a | 0.9952 | 0.9978 | 0.9908 | 0.9984 | **0.9943** | 0.162% | 0.99969 | 0.99966 |

**Table 2. Confusion counts on test.**

| Detector | TN | FP | FN | TP |
|---|---:|---:|---:|---:|
| LightGBM | 15,405 | 24 | 48 | 11,411 |
| ExtraTrees | 15,377 | 52 | 142 | 11,317 |
| Logistic Regression | 15,291 | 138 | 606 | 10,853 |
| 2-of-3 quorum | 15,404 | 25 | 105 | 11,354 |

![Figure 1. Held-out test metrics per detector and quorum, with false positive rate on the right panel.](../../experiments/figures/fig_ml_metrics.png)

![Figure 2. Confusion matrices on the held-out test split.](../../experiments/figures/fig_confusion_matrices.png)

**The quorum does not beat the best single detector.** LightGBM was the best single model by validation F1 and remains the best on test (F1 0.9969 vs 0.9943; accuracy 0.9973 vs 0.9952; recall 0.9958 vs 0.9908). The quorum produces 130 errors (25 false positives and 105 false negatives) compared with LightGBM's 72 (24 and 48). It does outperform ExtraTrees and Logistic Regression, and its FPR (0.162%) is far below the 1% cap and close to LightGBM's 0.156%. The practical reading is that a 2-of-3 majority is a consensus rule, not an accuracy upgrade: when two weaker detectors agree on an error, the stronger detector is outvoted.

**Error overlap.** Figure 6 and `error_analysis.json` quantify the correlation. Of 26,888 samples, 26,051 (96.9%) had all three detectors correct, 707 had exactly one wrong, 87 had exactly two wrong and 43 had all three wrong. Every sample with two or more wrong detectors necessarily yields a wrong quorum, accounting for all 130 quorum errors (87 + 43). Pairwise co-error counts are 56 (LightGBM+ExtraTrees), 50 (LightGBM+LogReg) and 110 (ExtraTrees+LogReg). LightGBM alone was wrong on 9 samples and the quorum rescued 9 samples where LightGBM erred; however, LightGBM was correct while the quorum was wrong on 67 samples. Logistic Regression alone was wrong on 627 samples; its false negatives concentrate in families such as `upatre` (52), `gandcrab` (43), `wacatac` (40), `padodor` (24) and `bladabindi` (21), whereas LightGBM's errors are spread thinly (`chir` 7, `bladabindi` 3, `wacatac` 2, and many families with 1–2). The unstable behaviour is driven by the two weaker models agreeing in the wrong direction. The prototype deliberately keeps a real failure case as a demo fixture: row 130355, a malicious `wacatac` sample that all three detectors label benign. We chose not to hide it.

### 8.2 Systems performance (RQ3)

Table 3 summarises the N = 50 paired benchmark; Figures 3–5 show latency/throughput, gas by attestation position and storage per sample.

**Table 3. Systems benchmark on local Hardhat, N = 50 (25 benign / 25 malicious), automine.**

| Metric | AVR on-chain | Centralized SQLite | Ratio / note |
|---|---:|---:|---|
| Gas per sample, mean | 396,423 | 0 | deterministic |
| Attestation gas, mean | 132,141 | 0 | 3 attestations/sample |
| — first attestation, mean | 142,664 | – | initialises tally slots |
| — second/finalising, mean | 128,452 | – | includes cold verdict store |
| — third/post-finalisation, mean | 125,307 | – | updates existing tallies only |
| Confirmation/write latency, median | 11.17 ms | 0.74 ms | on-chain send→receipt vs row commit |
| Confirmation/write latency, p95 | 14.31 ms | 0.95 ms | |
| Time-to-verdict, median | 31.21 ms | 4.43 ms | on-chain ≈ 7.04× |
| Time-to-verdict, p95 | 39.69 ms | 4.84 ms | |
| Sequential throughput | 11.07 samples/s | 125.70 samples/s | baseline ≈ 11.35× faster |
| Verdict query latency, median | 5.859 ms | 0.679 ms | `eth_call` vs SQLite `SELECT`; ≈ 8.64× |
| Verdict query latency, p95 | 6.760 ms | 0.759 ms | |
| Registry storage per sample | 416 B EVM slots | 1,146.9 B SQLite incremental | excludes logs/receipts/calldata |
| Off-chain evidence per sample, mean | 1,060.4 B | 1,060.4 B | shared design |
| Illustrative cost @ 20 gwei, $3,000/ETH | $23.79 / sample | $0 | illustrative only, not a public-network measurement |

![Figure 3. Ledger latency (log scale) and sequential throughput, on-chain vs centralized.](../../experiments/figures/fig_system_latency_throughput.png)

![Figure 4. Gas by attestation position.](../../experiments/figures/fig_gas_by_position.png)

![Figure 5. Per-sample storage: EVM slots, SQLite incremental bytes and shared evidence.](../../experiments/figures/fig_storage.png)

The on-chain pass processed 50 samples in 4.52 s (11.07 samples/s) including mirror updates; the centralized pass took 0.40 s (125.7 samples/s). Gas is highest for the first attestation (142,664), because it initialises zero-to-non-zero slots for the attestation and the sample tallies; the finalising attestation is slightly cheaper (128,452) and the post-finalisation attestation cheapest (125,307), consistent with EVM cold/warm and zero-to-non-zero storage pricing. The mean gas per sample is 396,423, about 18.9× the 21,000-gas intrinsic cost of a plain ETH transfer (396,423/21,000 ≈ 18.9×). The on-chain registry stores fewer total bytes per sample (416 B on-chain + 1,060 B evidence ≈ 1,476 B) than the centralized design (1,147 B SQLite + 1,060 B evidence ≈ 2,207 B), but its bytes are replicated ledger state that costs gas and whose writes are roughly an order of magnitude slower in this local setting. Query latency is 8.6× higher for `eth_call` through web3.py than for an in-process SQLite read. The two designs incur the same off-chain evidence cost.

**Sanity check.** After the benchmark, `verify_sample` passed on all 50 on-chain samples, confirming that the measured attestations, evidence files and mirror rows are consistent.

### 8.3 Security and tamper-evidence results (RQ2)

Table 4 lists the seven scripted checks; all seven passed (`security_checks.json`). The run used a fresh contract, an initial verified hero state (row 95145, malicious `autoit`, 3/3 malicious votes), and before/after on-chain snapshots for each check.

**Table 4. Security and tamper-evidence checks T1–T7 (7/7 passed).**

| ID | Scenario | Observed result |
|---|---|---|
| T1 | Unregistered account calls `attest` | Reverted `not detector`; snapshot unchanged. |
| T2 | Registered detector attests twice | Reverted `already attested`; snapshot unchanged. |
| T3 | Edit stored evidence JSON after attestation | Verifier failed with `evidence_hash_mismatch`; on-chain snapshot unchanged; restore → `ok=True`. |
| T4 | Edit off-chain summary verdict | AVR verifier failed with `offchain_summary_mismatch`; chain unchanged; restore → ok. The centralized baseline served the altered verdict 1 → 0 with no internal error (its rows still implied malicious); external audit flagged it inconsistent. |
| T5 | Delete an evidence file | Verifier failed closed with `missing_evidence`; on-chain verdict still malicious; restore → ok. |
| T6 | One detector lies, other two honest | Sequence: rogue vote malicious → 1/0 unfinalised; honest vote benign → 1–1 unfinalised; second honest vote benign → finalised benign 2–1; all three attestations stored; verifier ok. |
| T7 | Third detector offline, remaining two split 1–1 | Finalised = false; votes 1–1; third attested = false; verifier ok on consistent partial records. A centralized operator could still write and serve verdict 1 directly. |

![Figure 6. Error overlap: quorum errors require at least two wrong detectors.](../../experiments/figures/fig_error_analysis.png)

The contrast in T4 is the clearest illustration of the design difference. In the on-chain registry, the final verdict lives in contract storage that no test operation can rewrite; tampering with the off-chain summary creates a checkable contradiction. In the centralized baseline, the operator's `admin_alter_verdict` changes the served summary and any normal client receives the altered value; only an external party that compares the summary with its own attestation rows can notice. T6 shows both the strength and the limit of the quorum: two honest detectors override one liar and the false claim remains visible on-chain, but this relies on at least two detectors being honest. The verifier for the T6 sample returns `ok=True` because every on-chain claim matches its evidence commitment; integrity of publication is not a proof of truthfulness. T5 shows the fail-closed availability trade-off, and T7 shows the liveness trade-off of requiring two matching votes: with one detector offline, a genuine disagreement yields no verdict, while the centralized baseline would happily serve whatever the operator wrote.

### 8.4 Contract and software tests

All 12 Hardhat contract tests pass, covering constructor membership validation, absence of admin, invalid inputs, non-detector and duplicate reverts, event fields, 1–1 unfinalised state, finalisation at the second matching vote, immutability of the final verdict after subsequent dissent, and views. All 40 Python tests pass (including live integration tests against the local node): canonical JSON and known keccak regression vector, Python/Node keccak parity, evidence validation and overwrite protection, threshold selection edge cases and frozen-threshold invariants, quorum patterns, fixture predictions (including the deliberate error fixture), SQLite mirror semantics, centralized override, end-to-end attestation and verification, tamper/restore for evidence/summary/deletion, access-control probes, the rogue-detector scenario, and the external audit of a tampered centralized verdict.

---

## 9. Discussion

### 9.1 Answers to the research questions

**RQ1.** All three detectors perform well on the held-out random BODMAS split (F1 0.9669–0.9969, FPR ≤ 0.894%), with LightGBM the strongest. The 2-of-3 quorum reaches F1 0.9943, below LightGBM. Quorum errors occur only when at least two detectors are wrong; they are correlated errors (43 samples wrong for all three; 87 with exactly two wrong). The quorum does not improve accuracy and can dilute a stronger detector when the two weaker ones agree on an error.

**RQ2.** Yes, within the stated trust model. The contract rejected unauthorised and duplicate writes without changing state, and the verifier detected edited, deleted and summary-tampered off-chain artefacts while the on-chain verdict stayed intact. A rogue detector was outvoted 2-of-1 with its dissent preserved, and a 1–1 split with an offline third detector stayed unfinalised. The centralized baseline accepted a silent verdict override and served it without internal error. The important qualifications are that the guarantee is integrity of published claims and quorum enforcement—not detector honesty—and that off-chain deletion is an availability attack which makes verification fail closed.

**RQ3.** On the local Hardhat testbed, on-chain consensus costs 396,423 gas per sample (about 19× a base-value ETH transfer of 21,000 gas), 31.2 ms median time-to-verdict versus 4.4 ms (≈7×), 11.1 versus 125.7 samples per second sequentially, and 5.9 versus 0.7 ms median verdict query latency. It uses 416 B of packed EVM storage per sample, less raw state than the 1,147 B SQLite row, but replicated ledger storage is far more expensive per byte. Both share ≈1,060 B of off-chain evidence per sample. At an illustrative 20 gwei and $3,000/ETH, gas alone would be about $24 per sample; this is a conversion for intuition, not a fee prediction.

### 9.2 When is the blockchain layer justified?

The benchmark shows a real, measurable overhead: roughly an order of magnitude in latency and throughput locally, plus non-zero gas and ledger state. That overhead buys a specific property: a shared rulebook and append-only record that no single participant can rewrite, enforced by code that all parties can inspect. It is justified when several independent detector operators and consumers need to agree on who may publish, how many agreeing detectors finalise a verdict, and what each detector committed to—and no single administrator is trusted. When one organisation owns both detectors and registry, a signed append-only database with transparency logging may deliver comparable tamper-evidence at much lower cost. The prototype quantifies the price of the stronger property rather than claiming that every registry needs a blockchain.

### 9.3 Correlated errors and limits of voting

A majority vote only improves over its members when errors are sufficiently independent. Our three models share the same 2,381 features and the same training rows, and the logistic regression model even selects features using LightGBM's training gain. The result is correlated failure: 43 samples were wrong for all three models, and the quorum produced more errors than LightGBM. This is not a defect of the blockchain layer, but it is a central caveat for any quorum-based accountability design: on-chain consensus over off-chain oracles can certify a collectively wrong answer. The genuinely diverse, independently operated detectors required for a stronger claim also need governance and identity beyond three local Hardhat accounts, which this project does not attempt.

### 9.4 Limitations

**Measurement and deployment.** Hardhat automine is a single node with instant mining. Gas and storage reflect this contract's layout; different packing, batching or an L2 would change them. EVM storage bytes exclude logs, receipts and calldata, so total ledger growth is larger than 416 B/sample. Latency includes web3.py RPC and gas estimation on a local loopback interface, and throughput is sequential with a single client; both are implementation-specific. The SQLite baseline is tuned (persistent connection, WAL, `synchronous=NORMAL`) to avoid an unrealistically slow default journal on the test disk. ML inference (≈9 s for 50 samples across three detectors and evidence writing) dominates end-to-end wall-clock time in both designs and is excluded from ledger metrics. Wall-clock measurements vary by machine.

**Data and generalisation.** The evaluation uses one dataset, one random split, three model families and one feature representation. The random split shares time periods between train and test and is optimistic for future malware; BODMAS static features make the task relatively easy (test F1 above 0.99 for the tree models). Labels are accepted as given. No adversarial evasion, drift, calibration or cross-dataset evaluation was performed. Confidence basis points are uncalibrated.

**Security scope.** The local node is not decentralised, does not test consensus, reorgs or chain-level attacks, and fixed local accounts do not test key management. Membership is fixed at deployment with no governance, staking or Sybil resistance; two colluding or compromised detectors defeat the quorum. Off-chain evidence availability is assumed: deleting evidence makes verification fail closed but does not recover the evidence. Hashes on a public ledger would be vulnerable to dictionary matching; this testbed is local. The verifier proves consistency and commitment, not that features came from an untampered binary or that a verdict is correct. T1–T7 are scripted checks on one deployment, not a substitute for a security audit.

**Implementation.** The project is intentionally a local Python/Streamlit prototype; it has no service API, containerisation, multi-user authentication or remote evidence store. Those were cut to protect the four-day scope.

### 9.5 Threats to validity and what would strengthen the study

Construct validity would improve with an independent, calibrated notion of storage including logs and calldata, gas measured on a real testnet alongside local numbers, and a latency model separating RPC overhead from block time. Internal validity would improve with confidence intervals over multiple seeds, both random and temporal splits, and a benchmark with pre-estimated gas and batched submissions while still reporting the naive path. External validity would improve with additional datasets (EMBER [2], EMBER2024 [3]), more diverse detectors (including independently trained or differently featured models) and an evaluation of correlated errors against detector diversity. Security conclusions would be strengthened by negative tests on malformed calldata, fuzzing the contract and measuring verifier completeness against a richer adversary model including off-chain storage tampering before attestation. None of these changes the headline of this prototype: the on-chain layer supplies tamper-evident quorum provenance at a measured overhead and does not improve detection accuracy.

---

## 10. Conclusion and future work

We built and evaluated AVR, a quorum-attested, evidence-anchored verdict registry for static-malware detector outputs. Three heterogeneous CPU-only detectors classify BODMAS feature vectors off-chain and commit evidence hashes through an ownerless Solidity contract that enforces a 2-of-3 quorum. The contract, verifier and dashboard are exercised by 12 contract tests, 40 Python tests and seven scripted tamper/misuse scenarios, all passing. On held-out test data the best single detector, LightGBM, reaches F1 0.9969 while the quorum reaches 0.9943, and we report that the quorum does not improve detection. On a local Hardhat benchmark the on-chain registry costs a mean 396,423 gas per sample, 31.2 ms median time-to-verdict and 11.1 samples/s sequential throughput versus 0 gas, 4.4 ms and 125.7 samples/s for an equivalent centralized SQLite registry; both keep ≈1,060 B of evidence per sample off-chain. Tamper and misuse checks show that off-chain edits and deletions are detected fail-closed, unauthorised and duplicate attestations revert, a lying detector is outvoted with dissent preserved, and a 1–1 split stays unfinalised.

Future work follows directly from the limitations: replace local single-node deployment with a multi-node testnet or permissioned network and test chain-level failure modes; move evidence to content-addressed storage (e.g., IPFS) with availability incentives; use salted commitments and a privacy analysis for public ledgers; evaluate temporal splits, drift and calibration, ideally on EMBER datasets; study detector diversity and correlated errors with independently operated models; add governance and key management for dynamic membership without making the contract owner-controlled; and explore batching or L2 deployment to reduce gas and latency while preserving verifiability.

---

## 11. References

[1] L. Yang, A. Ciptadi, I. Laziuk, A. Ahmad, and A. Wang, "BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware," *IEEE Security and Privacy Workshops (SPW)*, 2021. DOI: 10.1109/SPW53761.2021.00020. Dataset page: https://whyisyoung.github.io/BODMAS/; repository: https://github.com/whyisyoung/BODMAS.

[2] H. S. Anderson and P. Roth, "EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models," *arXiv:1804.04637*, 2018. Repository: https://github.com/elastic/ember.

[3] R. Joy et al., "EMBER2024: A Benchmark Dataset for Enhanced Analysis of Evolving Malware," *arXiv:2506.05074*, KDD 2025. Repository: https://github.com/FutureComputing4AI/EMBER2024.

[4] "Cyber Threat Intelligence on Blockchain: A Systematic Literature Review," *Computers*, vol. 13, no. 3, art. 60, 2024. https://www.mdpi.com/2073-431X/13/3/60.

[5] D. Chatziamanetoglou and K. Rantos, "A Proof-of-Quality Consensus Algorithm for Blockchain-Based Cyber Threat Intelligence Sharing," *Security and Communication Networks*, 2023. https://onlinelibrary.wiley.com/doi/10.1155/2023/3303122.

[6] Hardhat documentation, Hardhat 3.25.0, https://hardhat.org/docs/getting-started.

[7] G. Wood, "Ethereum: A Secure Decentralised Generalised Transaction Ledger," Ethereum Yellow Paper; S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," 2008.

[8] Solidity releases (0.8.39, 0.9.0), https://www.soliditylang.org/blog/; web3.py 8.0.0, https://pypi.org/project/web3/8.0.0/; scikit-learn, LightGBM, Streamlit and pandas documentation as used by the pinned environment.

---

## Appendix A. Reproduction commands

```powershell
# Terminal 1: local chain
cd "E:\OpenCode Projects\Blockchain\chain"; npx hardhat node

# Terminal 2: data and ML (requires BODMAS bodmas.npz + bodmas_metadata.csv in data\raw\)
cd "E:\OpenCode Projects\Blockchain"
.\.venv\Scripts\python.exe scripts\make_splits.py
.\.venv\Scripts\python.exe scripts\train_models.py
.\.venv\Scripts\python.exe scripts\evaluate_ml.py
.\.venv\Scripts\python.exe scripts\make_fixtures.py

# Evaluation artifacts
.\.venv\Scripts\python.exe scripts\benchmark_systems.py
.\.venv\Scripts\python.exe scripts\tamper_demo.py
.\.venv\Scripts\python.exe scripts\make_figures.py

# Tests
.\.venv\Scripts\python.exe -m pytest tests -q
cd chain; npx hardhat test; cd ..

# Demo
.\.venv\Scripts\python.exe scripts\reset_demo.py
.\.venv\Scripts\streamlit.exe run ui\streamlit_app.py
```

## Appendix B. Artifact index

| Artifact | Path |
|---|---|
| Contract and tests | `chain/contracts/ThreatRegistry.sol`, `chain/test/ThreatRegistry.test.ts` |
| Python package | `app/config.py`, `data.py`, `ml.py`, `evidence.py`, `chain.py`, `registry_onchain.py`, `registry_central.py`, `service.py`, `verify.py` |
| Dashboard | `ui/streamlit_app.py` |
| Scripts | `scripts/make_splits.py`, `train_models.py`, `evaluate_ml.py`, `make_fixtures.py`, `reset_demo.py`, `benchmark_systems.py`, `tamper_demo.py`, `make_figures.py` |
| Results | `experiments/results/*.json`, `*.csv`, `*.md` |
| Figures | `experiments/figures/fig_*.png/.pdf` |
| Tests | `tests/` (40 passing) |
| Docs | `README.md`, `docs/interfaces.md`, `docs/data_card.md`, `docs/evaluation.md`, `docs/demo_script.md`, `models/model_card.md` |
| Slides / video | `docs/slides/`, `docs/demo/` |

## Appendix C. Safety statement

No malware binaries were downloaded, stored, generated, unpacked or executed at any point. BODMAS `bodmas.npz` provides pre-extracted numerical feature vectors and `bodmas_metadata.csv` provides hash IDs, timestamps and family labels; the binaries archive was deliberately excluded. Raw features and metadata, trained model artefacts and runtime ledger state are gitignored and excluded from the submission. The system is a defensive classifier prototype evaluated offline on held-out research data and is not intended for operational malware scanning or automated blocking decisions.

## Appendix D. AI-tool-use disclosure

Generative AI assistance was used for code drafting and refactoring, test scaffolding, documentation/report drafting, slide and figure generation support, and consistency checks. All reported numbers were produced by the scripts in this repository and cross-checked against saved artifacts; the team is responsible for verifying correctness and adapting this disclosure and the team-name placeholders before submission.
