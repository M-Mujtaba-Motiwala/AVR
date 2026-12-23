# Evaluation protocol and results reference

This document defines how the numbers in the report and README were produced, what each metric means, and the threats to validity. All result files live in `experiments/results/`; figures are generated from them by `scripts/make_figures.py`.

## 1. Research questions → experiments

| RQ | Experiment | Script | Result artifact |
|---|---|---|---|
| RQ1 detection | Held-out test evaluation of 3 detectors + 2-of-3 quorum | `scripts/train_models.py`, `scripts/evaluate_ml.py` | `ml_metrics.json`, `ml_metrics.csv`, `evaluation_summary.json`, `training_summary.json`, `error_analysis.json` |
| RQ2 integrity | Scripted tamper/security checks T1–T7 + centralized comparison | `scripts/tamper_demo.py` | `security_checks.json`, `security_checks.md` |
| RQ3 cost | N=50 systems benchmark, on-chain vs centralized | `scripts/benchmark_systems.py` | `benchmark.json`, `benchmark.md`, `benchmark_attestations.csv`, `benchmark_samples.csv` |
| Correctness | Contract unit tests + Python tests | `npx hardhat test`, `pytest tests` | local logs (tests re-runnable) |

## 2. Detection evaluation (RQ1)

### 2.1 Data and split

- BODMAS `bodmas.npz` + `bodmas_metadata.csv`, validated by `scripts/make_splits.py` (see `docs/data_card.md`).
- Stratified random 70/10/20 split, seed 42: train 94,104 / validation 13,443 / test 26,888. The test split was touched once after thresholds were frozen.

### 2.2 Models and training

| Detector | Model ID | Configuration | Train time |
|---|---|---|---:|
| D1 | `lightgbm-v1` | `LGBMClassifier(n_estimators=1000, learning_rate=0.05, num_leaves=63, colsample_bytree=0.8, reg_lambda=1.0, random_state=42)`, early stopping 50 on validation binary logloss (best iteration 468) | 150.4 s |
| D2 | `extratrees-v1` | `ExtraTreesClassifier(n_estimators=150, max_features="sqrt", max_depth=26, min_samples_leaf=2, random_state=42, n_jobs=-1)` | 84.2 s |
| D3 | `logreg-v1` | `StandardScaler` + `LogisticRegression(C=1.0, max_iter=300, solver="lbfgs", random_state=42)` on the top 300 features by LightGBM training gain | 4.0 s |

CPU-only, no GPU/deep learning. Training times are wall-clock on the development laptop and are indicative only.

### 2.3 Threshold rule (tuned on validation only)

For each detector, candidate thresholds are a dense grid `linspace(0,1,1001)` plus 501 empirical probability quantiles plus `max(prob) + 1e-6` (always-predict-benign). Ties break by `(F1, precision, recall)`.

1. Among thresholds with validation `FPR = FP/(FP+TN) <= 0.01`, select the maximum validation F1.
2. If no threshold satisfies the FPR cap (impossible in practice for a non-negative cap because always-benign has FPR 0), fall back to the unconstrained max-F1 threshold and record `constraint_met = false` and a reason.

Resulting frozen thresholds: **LightGBM 0.430, ExtraTrees 0.506, Logistic Regression 0.825** (`threshold_bps` 4300 / 5060 / 8250). All three met the constraint on validation (FPR 0.000389, 0.00233, 0.00972).

**Confidence** (for evidence/attestation only): `confidence_bps = round(max(p, 1-p) * 10000)` where `p = P(malicious)`. It is derived from raw model scores and is **not claimed to be calibrated**.

### 2.4 Quorum rule

Each detector emits a hard verdict (`1` if `p >= threshold`). The quorum verdict is malicious iff at least 2 of 3 detector verdicts are malicious; otherwise benign. On-chain this is enforced by `ThreatRegistry`: the second matching attestation finalises the verdict and later attestations cannot change it. For ROC-AUC/PR-AUC curves only, the quorum score is defined as the mean of the three `P(malicious)` values; hard-metric definition is unaffected.

### 2.5 Metric definitions

- Accuracy = (TP+TN)/N; Precision = TP/(TP+FP); Recall/TPR = TP/(TP+FN); Specificity = TN/(TN+FP).
- F1 = 2·TP/(2·TP+FP+FN). False positive rate FPR = FP/(FP+TN) (benign samples flagged malicious).
- ROC-AUC and PR-AUC use `sklearn.metrics.roc_auc_score` and `average_precision_score` on the scores above.
- Confusion counts are stored in every metrics object (`tn, fp, fn, tp`).

### 2.6 Results (held-out test, n = 26,888; 15,429 benign / 11,459 malicious)

| Detector | Thr. | Acc. | Prec. | Recall | Spec. | F1 | FPR | ROC-AUC | PR-AUC | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LightGBM | 0.430 | 0.9973 | 0.9979 | 0.9958 | 0.9984 | **0.9969** | 0.156% | 0.99987 | 0.99985 | 15,405 | 24 | 48 | 11,411 |
| ExtraTrees | 0.506 | 0.9928 | 0.9954 | 0.9876 | 0.9966 | 0.9915 | 0.337% | 0.99957 | 0.99951 | 15,377 | 52 | 142 | 11,317 |
| Logistic Regression | 0.825 | 0.9723 | 0.9874 | 0.9471 | 0.9911 | 0.9669 | 0.894% | 0.99644 | 0.99398 | 15,291 | 138 | 606 | 10,853 |
| 2-of-3 quorum | n/a | 0.9952 | 0.9978 | 0.9908 | 0.9984 | **0.9943** | 0.162% | 0.99969 | 0.99966 | 15,404 | 25 | 105 | 11,354 |

**Best single detector by validation F1:** LightGBM (`lightgbm-v1`). The quorum's test F1 (0.9943) is lower than LightGBM's (0.9969), as are its accuracy (0.9952 vs 0.9973) and recall (0.9908 vs 0.9958). It has one more false positive than LightGBM (25 vs 24) and more than twice as many false negatives (105 vs 48), although it does have fewer false negatives than ExtraTrees (142) and Logistic Regression (606). We report this as-is.

### 2.7 Error overlap / correlated errors

From `experiments/results/error_analysis.json` (computed from `data/processed/test_predictions.npz`):

| Statistic | Value |
|---|---:|
| Errors: LightGBM (FP / FN / total) | 24 / 48 / 72 |
| Errors: ExtraTrees | 52 / 142 / 194 |
| Errors: Logistic Regression | 138 / 606 / 744 |
| Errors: 2-of-3 quorum | 25 / 105 / 130 |
| Samples with 0 wrong detectors | 26,051 |
| Samples with exactly 1 wrong detector | 707 |
| Samples with exactly 2 wrong detectors (all quorum errors) | 87 |
| Samples with all 3 wrong (all quorum errors) | 43 |
| Pairwise co-errors: LightGBM + ExtraTrees | 56 |
| Pairwise co-errors: LightGBM + LogReg | 50 |
| Pairwise co-errors: ExtraTrees + LogReg | 110 |
| Samples where any detector wrong | 837 |
| LightGBM wrong but quorum correct | 9 |
| LightGBM correct but quorum wrong | 67 |
| Alone-wrong counts (LightGBM / ExtraTrees / LogReg) | 9 / 71 / 627 |
| Unanimous decisions | 26,094 (97.05%) |
| Non-unanimous decisions | 794 |

All 130 quorum errors occur on samples where at least two detectors are wrong; 43 are samples where every detector is wrong. The quorum fails to rescue 67 of LightGBM's correct decisions because the two weaker detectors agree on the wrong label. Top Logistic Regression false-negative families: `upatre` (52), `gandcrab` (43), `wacatac` (40), `padodor` (24), `bladabindi` (21), `ganelp` (19), `tescrypt` (18), `startpage` (13). Top LightGBM FN families: `chir` (7), `bladabindi` (3), `wacatac` (2), several with 2 each.

## 3. Systems benchmark (RQ3)

### 3.1 Fixtures and order

- N = 50 held-out test samples from `data/fixtures/demo_samples.json["benchmark"]["samples"]`: 25 benign + 25 malicious, disjoint from demo and security fixtures (`all_disjoint = true`). Default N is 50; `--n` can reduce it for smoke tests.
- Same order used for both modes. Models are loaded once before timing.

### 3.2 Procedure (per `scripts/benchmark_systems.py`)

1. Reset both registries and off-chain evidence, delete tamper backups, deploy a fresh `ThreatRegistry` on the local Hardhat node (chain ID 31337, automine) and log the deployment.
2. **Common ML phase (excluded from ledger timings):** run the three detectors for all 50 samples and write canonical evidence files for each registry. Total measured in the log (≈9 s); not included in either registry's timings.
3. **On-chain pass:** for each sample in order, submit `attest` from the three detector accounts sequentially. For each transaction measure:
   - `latency_seconds`: gas estimate + send + receipt wait (monotonic);
   - `confirmation_seconds`: send → receipt (excludes gas estimate);
   - `gas_used` from the receipt;
   - receipt events; finalising transaction identified by `VerdictFinalized`.
   After each receipt, mirror the row/summary into the off-chain SQLite (inside the pass; same for both modes conceptually, though the baseline writes its own summary).
   `time_to_verdict`: from the first attestation's send timestamp to the receipt timestamp of the transaction that emitted `VerdictFinalized` (monotonic `perf_counter` values stored in each tx result).
4. After the on-chain pass: run 25 × 50 `getVerdict` `eth_call` queries and record latency.
5. **Centralized pass:** clear/checkpoint the centralized SQLite before measuring the empty schema size; for each sample, write three attestation rows through `record_central_attestation` (persistent connection, WAL, `synchronous=NORMAL`) with per-row `perf_counter` timing, then run `finalize_central` and time it. `time_to_verdict` is measured from just before the first row write to after `finalize_central` returns. Then 25 × 50 SQLite verdict lookups.
6. After both passes: `PRAGMA wal_checkpoint(TRUNCATE)` on the centralized DB, measure total bytes (main + WAL + SHM) minus empty-schema size; compute off-chain evidence byte sizes for both.
7. Verify all 50 on-chain samples with `verify.verify_sample` (sanity check, 50/50 passed).

### 3.3 Metric definitions

| Metric | Definition |
|---|---|
| Gas per attestation | `receipt.gasUsed`; reported overall and by position (first, second, third), plus finalising vs non-finalising tx means |
| Gas per sample | sum of the three attestations for a sample; mean/median/p95/min/max across N |
| Confirmation/write latency | on-chain: `confirmation_seconds` per attestation (send → receipt, excludes gas estimation; gas-estimation-inclusive figures also saved as `including_gas_estimate`); centralized: per-row write latency. Median/p95 over all rows |
| Time-to-verdict | on-chain: first attestation send → finalising receipt; centralized: before first row write → after finalisation. Median/p95 over N samples |
| Sequential throughput | N / wall-clock of the whole sequential pass (on-chain: three attestations + mirror + final read; centralized: three writes + finalise + read) |
| Verdict query latency | on-chain: `getVerdict` `eth_call`; centralized: `SELECT` of summary row. 1,250 calls each; median/p95 |
| Storage | **on-chain:** 416 B/sample of packed EVM storage slots (4 slots × 32 B per attestation + 1 slot × 32 B per sample verdict), excluding logs, receipts and calldata; **centralized:** SQLite main+WAL minus empty schema, bytes/sample; **shared:** mean canonical evidence bytes per sample (≈1,060.4 B) stored off-chain by both designs |
| Illustrative fee | mean gas/sample × 20 gwei × $3,000/ETH = $23.7854/sample; labelled illustrative only (no public-chain fee claim) |

### 3.4 Environment and run metadata

- Generated: `2026-12-18T20:39:58Z`; contract `0xa513E6E4b8f2a923D98304ec87F64353C4D5C853` (fresh deployment for the benchmark run); chain ID 31337; Hardhat automine.
- Platform `Windows-10-10.0.19045-SP0`; Python 3.13.2; Hardhat 3.25.0; web3.py 8.0.0; Node 22.14.0.
- Machine is a development laptop with an external/slow disk: SQLite default rollback-journal + synchronous=FULL cost ≈90 ms per commit, which is why the centralized service uses WAL + synchronous=NORMAL + persistent connection (≈0.7 ms per write). This is documented in code and results; both modes' evidence-file writes are included in their timings as implemented (on-chain pass writes mirror rows after each receipt; evidence files were pre-created for both). Rerunning on other hardware will change wall-clock numbers; gas and storage are deterministic for the fixture order.

### 3.5 Results

| Metric | AVR on-chain | Centralized baseline |
|---|---:|---:|
| Gas per sample, mean (median; p95) | 396,423 (396,413; 396,440) | 0 |
| Gas per attestation, mean (median) | 132,141 (128,510) | 0 |
| First attestation gas, mean | 142,664 | 0 |
| Second (finalising) gas, mean | 128,452 | 0 |
| Third (post-finalisation) gas, mean | 125,307 | 0 |
| Confirmation/write latency, median (p95) | 11.17 ms (14.31 ms) | 0.74 ms (0.95 ms) |
| Time-to-verdict, median (p95) | 31.21 ms (39.69 ms) | 4.43 ms (4.84 ms) |
| Sequential throughput | 11.07 samples/s | 125.70 samples/s |
| Verdict query latency, median (p95) | 5.859 ms (6.760 ms) | 0.679 ms (0.759 ms) |
| EVM storage per sample | 416 B | 0 (no chain) |
| SQLite incremental per sample | – | 1,146.9 B |
| Off-chain evidence per sample, mean | 1,060.4 B | 1,060.4 B |

Derived ratios in `benchmark.json["comparison"]`: on-chain/central median TTV ratio ≈ 7.04×; central/on-chain throughput ratio ≈ 11.35×; query median ratio ≈ 8.64×. Total measured bytes/sample including shared evidence: AVR ≈1,476 B, centralized ≈2,207 B; the on-chain design stores less total bytes but pays gas and latency.

## 4. Security experiments T1–T7 (RQ2)

Script: `scripts/tamper_demo.py`. It resets both registries, deploys a fresh contract, attests the hero sample (row 95145) on-chain and in the centralized baseline, verifies the initial state, and runs T1–T7. Each tamper check backs up original bytes/rows and restores them; T6 and T7 use separate security fixtures (`rogue_honest_benign` row 128576 benign; `split_third_offline` row 14876 malicious `dynamer`). Results: `security_checks.json/.md`, generated `2026-12-18T20:35:01Z`, contract `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9`, **7/7 PASS**.

| ID | Action | Expected | Observed |
|---|---|---|---|
| T1 | Unregistered account (#4) calls `attest` for hero sample | revert, no state change | reverted `not detector`; before/after snapshot identical |
| T2 | Registered detector 0 calls `attest` again for hero sample | revert, no state change | reverted `already attested`; snapshot identical |
| T3 | `tamper_evidence` on LightGBM evidence JSON (p_malicious_bps changed, canonical rewrite) | verify fails with hash mismatch, on-chain verdict unchanged, restore passes | `evidence_hash_mismatch`; chain snapshot identical; restore → `ok=True` |
| T4 | `tamper_summary` flips off-chain summary verdict 1→0; then `tamper_central_verdict` flips centralized served verdict 1→0 | AVR verifier flags `offchain_summary_mismatch`; centralized baseline serves altered value undetected to its clients; restore passes | as expected; `central_baseline_audit` after tamper: served 0, rows imply 1, inconsistent; its own service returns 0 without error |
| T5 | Delete ExtraTrees evidence file | verify fails closed (`missing_evidence`), on-chain verdict remains, restore passes | as expected; `ok=False`, on-chain verdict still malicious; restore → `ok=True` |
| T6 | One detector (LightGBM) submits fabricated malicious evidence/claim on benign fixture; ExtraTrees and LogReg submit real benign evidence | after rogue: 1 malicious 0 benign unfinalised; after first honest: 1–1 unfinalised; after second honest: finalized benign 2–1; all three attestations stored; verifier `ok=True` | exactly as expected; rogue claim remains on-chain for audit |
| T7 | Third detector offline; first two honestly split 1–1 on malicious fixture | unfinalised; verifier `ok=True` (partial records consistent); centralized operator can still write a verdict | finalized=False, 1–1, third attested=False, verify ok; centralized override served verdict 1 |

**Interpretation limits.** T6 assumes at least two honest detectors; the verifier proves each claim matches its evidence commitment, not that the detector was truthful. T5 demonstrates an availability limitation: the on-chain verdict survives but the evidence can no longer be verified, and the verifier refuses to pretend otherwise. The centralized comparison shows the absence of an independent anchor: the baseline can serve a mutated verdict without any internal inconsistency error (the contradiction is only visible to our external audit helper).

## 5. Automated tests

| Suite | Command | Count | Coverage |
|---|---|---:|---|
| Contract (Hardhat/Mocha/ethers) | `cd chain && npx hardhat test` | 12 | deployment/membership, no admin, invalid inputs, non-detector revert, duplicate revert, events, 1-1 split unfinalised, 2-of-3 finalisation, post-finalisation dissent immutable, views, no owner functions |
| Python (`pytest`) | `.\.venv\Scripts\python.exe -m pytest tests -q` | 40 | evidence canonicalisation/known hash/Node parity/validation/overwrite, threshold selection & frozen thresholds, quorum patterns, fixture detection including quorum-error fixture, SQLite mirrors & centralized override, live e2e attestation/verification, tamper/restore for evidence/summary/deletion, unauthorized/duplicate probes, rogue detector outvoted, centralized tamper audit |

Integration tests are skipped automatically if the Hardhat node is not running; pure unit tests still run.

## 6. Threats to validity

### Construct validity
- Gas is EVM `gasUsed` for this exact contract; a production design with batched attestations, different struct packing, EIP-4844 blobs or an L2 would have different costs.
- EVM storage per sample counts packed state slots only; it excludes event logs, transaction calldata and receipt storage, which also grow with every attestation. The comparison with SQLite (which counts DB bytes only) is therefore not a total-ledger-bytes comparison.
- The illustrative fiat fee is not a measurement. No public-chain deployment was performed.
- Hardhat automine mines each transaction in its own block instantly; latency does not represent block times on a real network.

### Internal validity
- Split seed and model seeds are fixed; fixtures were selected deterministically. Fixture selection used test predictions (for choosing interesting cases), but thresholds were not tuned on fixtures or test data, and the benchmark/security fixtures are used only for systems/security evaluation, never to select models.
- The centralized baseline uses SQLite WAL + `synchronous=NORMAL` with a persistent connection. This is a documented tuning choice; under default durability settings the central writes are ~100× slower on this machine, which would exaggerate the on-chain latency penalty. The evidence-file writes happen before the timed loops in both modes; the on-chain pass includes mirror inserts in its pass wall-clock, while the centralized pass includes its own row writes and finalisation. ML inference (~9 s for 50 samples, three detectors + evidence) is excluded from both ledger timings and dominates end-to-end wall time in either design.
- `time_to_verdict` on-chain includes three sequential RPC round trips, gas estimation and automine; the centralized version is an in-process SQLite call. This captures the cost of the actual prototype deployment, not an optimised production client (e.g., batched or pre-estimated gas).
- Wall-clock results depend on the machine; gas is deterministic given contract and fixture order.
- T1–T7 are scripted checks of expected outcomes on one deployment, not an exhaustive security audit.

### External validity
- Single dataset (BODMAS), single random split, one feature representation, three model families and one machine configuration. Results should not be generalised to other datasets, temporal splits, adversarial samples or public networks.
- The detector ensemble is correlated; results would differ with more diverse or independently trained detectors.
- Generalisation to real detector operators, key management, decentralised membership and public-chain economics is out of scope.

## 7. Reproducing

```powershell
# terminal 1
cd chain; npx hardhat node
# terminal 2 (project root, venv active)
python scripts\make_splits.py
python scripts\train_models.py
python scripts\evaluate_ml.py
python scripts\make_fixtures.py
python scripts\benchmark_systems.py
python scripts\tamper_demo.py
python scripts\make_figures.py
python -m pytest tests -q
cd chain; npx hardhat test; cd ..
python scripts\reset_demo.py
```

Expected artifacts are listed in `docs/interfaces.md` §7.
