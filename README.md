# AVR — Quorum-Attested, Evidence-Anchored Verdict Registry for Blockchain-Integrated Malware Detection

**Course project (semester 2026) — prototype, evaluation artifacts, report and demo.**

AVR lets three independent static-feature malware detectors publish verdicts to a small smart-contract registry (`ThreatRegistry.sol`). Each detector submits one attestation per sample: verdict, confidence, model identifier and a `keccak256` hash of an off-chain canonical-JSON evidence record. The contract finalises a verdict only when **two of the three** registered detectors agree. Off-chain evidence, summaries and an SQLite index are checked against the on-chain anchors by a fail-closed verifier.

> **Headline finding (honest):** the blockchain layer does **not** improve detection accuracy. On the held-out BODMAS test split the best single detector (LightGBM) reaches F1 **0.9969**, while the 2-of-3 quorum reaches F1 **0.9943**. The contribution is **tamper-evident, quorum-enforced provenance** and a **measured cost** (≈396k gas and ≈7× median time-to-verdict versus an otherwise identical centralized SQLite registry on a local Hardhat testbed), not accuracy.

> **Safety scope:** defensive detection only. This repository never downloads, stores, generates or executes malware binaries. It uses only the pre-extracted static feature vectors and metadata from BODMAS. Raw data and trained artifacts are gitignored and are not redistributed.

---

## 1. Research questions

| RQ | Question | Where answered |
|---|---|---|
| RQ1 | How well do three heterogeneous static-feature detectors — and a 2-of-3 majority quorum — perform on held-out BODMAS data (accuracy, precision, recall, F1, FPR)? | §6 results; `experiments/results/ml_metrics.*` |
| RQ2 | Does on-chain anchoring with contract-enforced quorum give tamper-evidence and reject unauthorised, duplicate or faulty attestations that a centralized registry accepts silently? | §8 tamper table; `experiments/results/security_checks.*`; `scripts/tamper_demo.py` |
| RQ3 | What are the gas, latency, throughput and storage overheads compared with an otherwise identical centralized SQLite registry? | §8 systems table; `experiments/results/benchmark.*`; `scripts/benchmark_systems.py` |

## 2. What is in this repository

```
Blockchain/
├─ app/                         Python core package
│  ├─ config.py                 paths, detector slots, pinned constants
│  ├─ data.py                   BODMAS loading/validation, canonical sample IDs, splits
│  ├─ ml.py                     training helpers, threshold rule, inference, quorum rule
│  ├─ evidence.py               canonical-JSON evidence + keccak256 helpers
│  ├─ chain.py                  web3.py client: deploy, attest, receipts, events, views
│  ├─ registry_onchain.py       off-chain mirror/index for the on-chain registry (SQLite)
│  ├─ registry_central.py       centralized baseline registry (same data, single writer)
│  ├─ service.py                live analysis → evidence → attestation orchestration
│  └─ verify.py                 fail-closed verifier, tamper/restore helpers, baseline audit
├─ chain/                       Hardhat 3.25 project (Solidity 0.8.39)
│  ├─ contracts/ThreatRegistry.sol
│  └─ test/ThreatRegistry.test.ts   12 contract tests (Mocha + ethers)
├─ scripts/
│  ├─ make_splits.py            validate data + stratified 70/10/20 split (seed 42)
│  ├─ train_models.py           fit 3 detectors + tune thresholds on validation only
│  ├─ evaluate_ml.py            one-shot held-out test evaluation
│  ├─ make_fixtures.py          deterministic demo, benchmark and security fixtures
│  ├─ reset_demo.py             clear state + deploy fresh contract
│  ├─ benchmark_systems.py      N=50 on-chain vs centralized systems benchmark
│  ├─ tamper_demo.py            scripted security checks T1–T7
│  ├─ make_figures.py           figures + error-overlap analysis from saved results
│  ├─ build_report.py           Markdown → styled HTML → PDF report builder
│  ├─ build_slides.py           PPTX deck generated from saved results (+ speaker notes)
│  └─ record_demo.py            Playwright backup-video/screenshot recorder
├─ ui/streamlit_app.py          Detect & Attest | Audit & Tamper | Evaluation
├─ tests/                       pytest unit + integration tests (40 tests)
├─ experiments/
│  ├─ results/                  JSON/CSV/Markdown result artifacts
│  └─ figures/                  PNG/PDF figures generated from results
├─ docs/
│  ├─ report/                   academic report (Markdown + PDF)
│  ├─ slides/                   presentation (PPTX + PDF + outline)
│  ├─ demo/                     backup demo video + storyboard
│  ├─ screenshots/              current dashboard preview images
│  ├─ script.docx               three-presenter video narration script
│  ├─ interfaces.md             frozen contract / evidence / verifier interfaces
│  ├─ data_card.md              dataset provenance, splits, ID policy, limitations
│  ├─ evaluation.md             evaluation protocol, metric definitions, threats
│  ├─ threat_model.md           actors, assumptions, in-scope / out-of-scope failures
│  └─ demo_script.md            8:30 live demo script + troubleshooting
├─ models/model_card.md         model card (artifacts themselves are gitignored)
├─ data/fixtures/demo_samples.json   deterministic fixture set (tracked)
├─ data/raw/ (ignored)          BODMAS features + metadata only
├─ data/processed/ (ignored)    splits, predictions, EDA summary
├─ offchain/ (ignored)          runtime evidence files, SQLite mirrors, tamper backups
├─ deployments/localhost.json (ignored)  generated deployment info
├─ PLAN.md                      approved plan, milestone log and status
├─ requirements.txt / requirements.lock.txt
└─ .gitignore
```

## 3. Architecture in one page

```
held-out BODMAS feature row (2,381 float32 values; no binary)
        │
        ├─ D1 LightGBM (threshold 0.430) ──┐
        ├─ D2 ExtraTrees (threshold 0.506) ├─ verdict, confidence_bps
        └─ D3 LogisticRegression (0.825) ──┘
        │
        ▼
canonical JSON evidence per (sample, detector)  ──►  off-chain file + SQLite index
        │  evidenceHash = keccak256(exact file bytes)
        ▼
ThreatRegistry.attest(sampleHash, verdict, confidenceBps, modelId, evidenceHash)
  • only the 3 registered detector addresses (fixed in constructor, no owner/admin)
  • exactly one attestation per (sample, detector); duplicates revert
  • 2 matching verdicts finalise the verdict; later dissent stored for audit
  • 1–1 split with third detector offline stays unfinalised (safety over liveness)
        │
        ▼
consumer reads getVerdict(sampleHash)        ──► authoritative on-chain verdict
verifier (verify_sample)                     ──► fail closed if evidence/summary/index
                                                 disagree with on-chain anchors
```

**What goes on-chain:** sample hash (`bytes32`), each detector's verdict, confidence in basis points, registered detector address, `modelId` (keccak256 of the text ID), evidence hash, timestamps, final verdict, vote tallies and finalisation timestamp.  
**What stays off-chain:** 2,381-dim feature vectors, probabilities in full precision, thresholds, the complete evidence JSON records, models, labels and metadata.

The contract, evidence schema and verifier checks are specified in [`docs/interfaces.md`](docs/interfaces.md). The threat model (actors, trust assumptions, in-scope and out-of-scope failures) is in [`docs/threat_model.md`](docs/threat_model.md), with the same material in §3 and §5.5 of the report and the checks in `docs/evaluation.md`.

### Dashboard preview

The current Streamlit interface is organized around sample inspection, detector outputs, registry actions, auditing and evaluation. The detector view visualizes each model's malicious probability against its frozen threshold and shows the 2-of-3 quorum projection. The Evaluation view complements these live views with saved detection, benchmark and security results.

**Hosted showcase:** [Open the Evaluation dashboard](https://avr-forensic-ledger.streamlit.app/). It defaults to the saved-results view when trained model metadata is not provisioned. If Detect & Attest is opened without the BODMAS data and trained models, it shows a clearly labeled, read-only preview from saved fixture outputs; this is not live inference, and registry writes are disabled. Live inference and chain actions require the private data/model artifacts and a configured RPC node.

<p align="center">
  <img src="docs/screenshots/dashboard-detect.png" alt="AVR Detect and Attest sample docket" width="49%">
  <img src="docs/screenshots/dashboard-registry.png" alt="AVR registry state and actions" width="49%">
</p>
<p align="center"><em>Current dashboard panels in Dark mode. These illustrative captures show the sample docket and the no-attestations registry state; no transaction was submitted to make them.</em></p>

## 4. Results at a glance

All numbers below come from saved artifacts in `experiments/results/`. The evaluation uses a single stratified random 70/10/20 split (seed 42). Thresholds were tuned on validation only to maximise F1 subject to FPR ≤ 1% (fallback: max F1), frozen before the test split was touched.

### 4.1 Detection on held-out test data (n = 26,888: 15,429 benign / 11,459 malicious)

| Detector | Threshold | Accuracy | Precision | Recall | Specificity | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LightGBM (`lightgbm-v1`) | 0.430 | 0.9973 | 0.9979 | 0.9958 | 0.9984 | **0.9969** | 0.156% | 0.99987 | 0.99985 |
| ExtraTrees (`extratrees-v1`) | 0.506 | 0.9928 | 0.9954 | 0.9876 | 0.9966 | 0.9915 | 0.337% | 0.99957 | 0.99951 |
| Logistic Regression (`logreg-v1`) | 0.825 | 0.9723 | 0.9874 | 0.9471 | 0.9911 | 0.9669 | 0.894% | 0.99644 | 0.99398 |
| **2-of-3 quorum** | n/a | 0.9952 | 0.9978 | 0.9908 | 0.9984 | **0.9943** | 0.162% | 0.99969 | 0.99966 |

**Honest interpretation.** The quorum beats ExtraTrees and Logistic Regression but is **below the best single detector (LightGBM) on F1, accuracy and recall** on this test split. Errors are correlated: 130 quorum errors consist of 87 samples where two detectors were wrong and 43 where all three were wrong; LightGBM was wrong but the quorum right on only 9 samples, while LightGBM was right but the quorum wrong on 67. The prototype deliberately includes a real quorum-error fixture (row 130355, malicious `wacatac`, all three detectors vote benign) rather than hiding it. See `experiments/results/error_analysis.json` and `fig_error_analysis.png`.

![Detection metrics](experiments/figures/fig_ml_metrics.png)

### 4.2 Systems benchmark (N = 50 held-out samples: 25 benign / 25 malicious, local Hardhat automine)

| Metric | AVR on-chain | Centralized SQLite baseline |
|---|---:|---:|
| Gas per sample (mean) | 396,423 | 0 |
| Confirmation/write latency per attestation, median (p95) | 11.17 ms (14.31 ms) | 0.74 ms (0.95 ms) |
| Time-to-verdict, median (p95) | 31.21 ms (39.69 ms) | 4.43 ms (4.84 ms) |
| Sequential throughput | 11.07 samples/s | 125.70 samples/s |
| Verdict query latency, median (p95) | 5.859 ms (6.760 ms) | 0.679 ms (0.759 ms) |
| Registry storage per sample | 416 B EVM slots (fixed contract storage) | 1,146.9 B SQLite incremental |
| Off-chain evidence per sample (shared design) | 1,060.4 B | 1,060.4 B |

Gas by attestation position (mean): first **142,664**, second/finalising **128,452**, third/post-finalisation **125,307**; mean per sample **396,423**. ML inference and evidence preparation are excluded from ledger timings (measured together as common work). At an illustrative 20 gwei / $3,000 ETH, 396,423 gas ≈ **$23.79 per sample** — a clearly labelled conversion, not a public-network measurement.

![Systems benchmark](experiments/figures/fig_system_latency_throughput.png)

### 4.3 Security and tamper-evidence checks (T1–T7, **7/7 passed**)

| ID | Scenario | Observed result |
|---|---|---|
| T1 | Unregistered account calls `attest` | Reverts `not detector`; on-chain state unchanged |
| T2 | Registered detector attests twice | Second transaction reverts `already attested`; state unchanged |
| T3 | Edit stored evidence JSON after attestation | Verifier fails with `evidence_hash_mismatch`; on-chain verdict unchanged; restore returns to verified state |
| T4 | Edit off-chain summary verdict | Verifier fails with `offchain_summary_mismatch`; the centralized baseline serves the altered verdict `1 → 0` with no detection; restore returns to verified state |
| T5 | Delete an off-chain evidence file | Verifier fails closed with `missing_evidence`; on-chain verdict still exists; restore returns to verified state |
| T6 | One detector lies, two are honest | After rogue + first honest vote: 1–1 unfinalised; second honest vote finalises benign 2-of-1; rogue claim remains on-chain for audit; verifier passes (it proves claims match commitments, not honesty) |
| T7 | Third detector offline, remaining two split 1–1 | No verdict finalised (safety over liveness); verification of partial records passes; centralized operator can still write and serve a verdict directly |

Full table with contract addresses and notes: `experiments/results/security_checks.md`.

## 5. Quick start (Windows PowerShell)

Prerequisites: Python 3.13, Node.js 22.x, npm. The project was developed and tested with Python 3.13.2, Node 22.14.0, Hardhat 3.25.0, Solidity 0.8.39 and web3.py 8.0.0.

```powershell
cd "E:\OpenCode Projects\Blockchain"

# 1. Python environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Hardhat toolchain (contract tests, compile, local node)
cd chain
npm install
npx hardhat test          # 12 passing contract tests
cd ..

# 3. Data: download bodmas.npz and bodmas_metadata.csv from the official BODMAS page
#    and place them in data\raw\ (gitignored). Do NOT download the binaries archive.
#    See docs/data_card.md for provenance and expected hashes.

# 4. Reproduce the pipeline
.\.venv\Scripts\python.exe scripts\make_splits.py
.\.venv\Scripts\python.exe scripts\train_models.py       # ~4 min on CPU
.\.venv\Scripts\python.exe scripts\evaluate_ml.py        # one-shot test evaluation
.\.venv\Scripts\python.exe scripts\make_fixtures.py
```

### Running the demo

Use two terminals.

**Terminal 1 — local Hardhat node (leave running):**

```powershell
cd "E:\OpenCode Projects\Blockchain\chain"
npx hardhat node
```

The chain is available at `http://127.0.0.1:8545`, chain ID `31337`. Its default accounts are used as deployer (#0), the three detectors (#1–#3) and an unregistered demo account (#4). These are public test keys only.

**Terminal 2 — reset state, then launch the dashboard:**

```powershell
cd "E:\OpenCode Projects\Blockchain"
.\.venv\Scripts\python.exe scripts\reset_demo.py
.\.venv\Scripts\streamlit.exe run ui\streamlit_app.py
```

Open the URL Streamlit prints (normally `http://localhost:8501`).

1. **Detect & Attest** — pick the default hero sample (row 95145, malicious `autoit`), inspect the three detector results, click **Attest on local chain · 3 transactions**, then **Attest in centralized baseline**. You should see three transaction hashes, `AttestationSubmitted` events (plus `VerdictFinalized` on the second), the green banner **MALICIOUS · 2-of-3**, and *Verification passed*.
2. **Audit & Tamper** — select the same sample. Click **Tamper evidence JSON** → verifier fails with `evidence_hash_mismatch`; **Restore off-chain files** → passes again. Repeat with **Tamper summary verdict**, **Delete evidence file**, **Attempt attestation from unregistered account** and **Attempt duplicate attestation from a detector**. Use **Tamper centralized verdict** to show that the centralized baseline serves the altered verdict while its own rows contradict it.
3. **Evaluation** — view the held-out test table, benchmark table and 7/7 security table read from saved result files.

To reset to a clean state at any time (also redeploys a fresh contract):

```powershell
.\.venv\Scripts\python.exe scripts\reset_demo.py
```

> The chain node must be running before `reset_demo.py`. If the node restarts, run `reset_demo.py` again because the old contract address no longer has code.

### Temporary hosted dashboard with an authenticated ngrok RPC

For a live presentation, the Streamlit Community Cloud app can call a Hardhat node running on the presenter's computer through an ngrok HTTPS endpoint. Keep the node and ngrok agent running for the whole demo. This is a temporary bridge, not a persistent deployment.

1. Start the local Hardhat node and configure an ngrok endpoint for port `8545` with a **Basic Auth** traffic policy. Do not expose the node without authentication; Hardhat's default development accounts are unlocked.
2. In the Streamlit Community Cloud app settings, add these secrets, replacing the values with the endpoint and credentials configured in ngrok:

   ```toml
   [avr_rpc]
   url = "https://your-ngrok-domain.ngrok-free.app"
   username = "your-rpc-username"
   password = "your-long-random-rpc-password"
   ```

   The app sends Basic Auth to the RPC endpoint. The URL and credentials are loaded from Streamlit secrets and must not be committed to Git. For local secret files, `.streamlit/secrets.toml` is gitignored.
3. Use a fresh Hardhat node and deploy the contract before the demo. If the node restarts, its chain state is reset and the contract must be deployed again.

See [ngrok's Basic Auth policy](https://ngrok.com/docs/gateway/traffic-policy/actions/basic-auth) and [Streamlit's secrets management guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management). The hosted demo includes the public deployment manifest and contract artifact, but not the local BODMAS data or trained model files. The authenticated tunnel enables registry access only; hosted detector inference remains a read-only fixture preview until those files are provisioned there. The saved Evaluation page does not require them.

Keep the Hardhat node and ngrok agent running for the whole demo. The deployment manifest and contract artifact contain public contract metadata, not private keys; never expose the Hardhat RPC without Basic Auth because its default accounts are unlocked.

### Reproducing the evaluation artifacts

With the Hardhat node running:

```powershell
.\.venv\Scripts\python.exe scripts\benchmark_systems.py   # resets state, deploys, runs N=50 both modes
.\.venv\Scripts\python.exe scripts\tamper_demo.py          # resets state, deploys, runs T1–T7
.\.venv\Scripts\python.exe scripts\make_figures.py         # figures + error_analysis.json
.\.venv\Scripts\python.exe -m pytest tests -q              # 40 tests (integration tests need the node)
cd chain; npx hardhat test; cd ..
.\.venv\Scripts\python.exe scripts\reset_demo.py           # leave a clean demo state
```

`benchmark_systems.py` and `tamper_demo.py` each reset registries and deploy a new contract. `tamper_demo.py` leaves its security fixtures attested; run `reset_demo.py` before a live demo. Expected console outputs for the committed results are in `experiments/results/benchmark.md` and `experiments/results/security_checks.md`.

> Note on `experiments/results/*.json`: contract addresses embedded in them are from the run that produced them. A later `reset_demo.py` deploys a different address; the benchmark/security scripts must be re-run to regenerate artifacts that reference the current contract. The Evaluation tab reads the saved files, so it is consistent with this README.

## 6. Testing

| Suite | Command | Result |
|---|---|---|
| Contract tests (Mocha + ethers) | `cd chain && npx hardhat test` | 12 passed |
| Python unit + integration | `.\.venv\Scripts\python.exe -m pytest tests -q` | 40 passed (integration tests skip automatically if the node is down) |

Python tests cover: canonical-JSON serialisation and known keccak vector; cross-language keccak parity with Node/ethers; evidence record validation and overwrite protection; threshold selection (constraint, tighter FPR, all-benign boundary, fallback) and frozen-threshold invariants; quorum-majority patterns; fixture predictions and honest quorum-error fixture; SQLite mirrors and centralized override; end-to-end live attestation, verification, tamper/restore, probes, and the rogue-detector 2-of-3 scenario.

Logs of the final runs: `experiments/pytest.log`, `experiments/tamper_demo.log`, `experiments/benchmark.log` (logs are gitignored by the `*.log` rule; they are local run evidence only).

## 7. Reproducibility notes

- **Pinned versions:** `requirements.txt` lists direct dependencies; `requirements.lock.txt` is the full `pip freeze` of the working environment. `chain/package.json`, `package-lock.json` pin the Hardhat toolchain. Solidity is pinned to `0.8.39` in `chain/hardhat.config.ts`.
- **Determinism:** split seed 42, model seeds 42, fixture rows fixed in `data/fixtures/demo_samples.json`, benchmark fixtures deterministic. Gas figures for a given contract/order are deterministic; wall-clock latency is environment-dependent and should be read as local-testbed numbers.
- **Raw data and artifacts:** `data/raw/*`, `data/processed/*`, `models/*` (except `models/model_card.md`), `offchain/*`, and `deployments/localhost.json` are gitignored. Raw BODMAS files are not redistributed. `data/fixtures/demo_samples.json` contains only indices, SHA-256 IDs, labels/families and expected detector outputs needed for demo fixtures.
- **One-shot test evaluation:** `evaluate_ml.py` writes `ml_metrics.json/csv` and `evaluation_summary.json`. Thresholds are loaded from `models/model_meta.json`, which is produced before test evaluation. The test split was evaluated once for the committed artifacts.
- **Benchmark protocol caveat:** the centralized baseline uses one persistent SQLite connection with WAL and `synchronous=NORMAL` so that it reflects a realistic service rather than paying a full fsync per row on the external test disk. This choice is documented in `app/registry_central.py` and in `benchmark.json`. On-chain timing includes web3.py RPC, gas estimation and Hardhat automine receipt latency; both modes include the same evidence-file writes. ML inference and evidence preparation are excluded from both modes.
- **Documentation and media tooling (build helpers only):** the prototype runs with `requirements.txt` / `requirements.lock.txt`. Rebuilding the report, slide deck or backup video additionally used `markdown`, `pymupdf`, `pypdf`, `python-pptx`, `playwright` (system Microsoft Edge channel) and `imageio-ffmpeg`; these are not runtime dependencies and are deliberately not listed as core requirements. Report: `.\.venv\Scripts\python.exe scripts\build_report.py`, then print `docs/report/report.html` to PDF with Edge and stamp page footers. Slides: `.\.venv\Scripts\python.exe scripts\build_slides.py`, then export `AVR_slides.pptx` to PDF from PowerPoint. Video/stills: see `docs/demo/storyboard.md` §3.

## 8. Limitations (what this project does not claim)

- **Not a decentralisation result.** Hardhat automine is a single-node local testbed. The contract rules and gas are real EVM semantics, but there is no real replication, consensus, reorg resistance or public-network fee/latency claim. The illustrative fee conversion is clearly labelled.
- **No accuracy improvement.** The quorum is below the best single model on the test split. Detector errors are correlated because the models share features and training data; heterogeneous model families reduce but do not eliminate this.
- **Random split, not temporal.** BODMAS spans 2019–2020 and concept drift is real. A stratified random split measures in-distribution generalisation, not future-malware detection. BODMAS features may also make the task comparatively easy; high scores should not be read as production readiness.
- **Trust assumption: ≥2 of 3 detectors honest.** The chain enforces rules and preserves dissent; it cannot detect a detector that lies with well-formed evidence. Contract membership is fixed at deployment — no governance, staking or Sybil resistance is implemented.
- **Off-chain availability.** On-chain verdicts survive deletion of off-chain evidence, but the verifier fails closed because the evidence can no longer be checked. Content-addressed storage (e.g. IPFS) is future work.
- **Commitments, not proof of origin.** A hash anchor proves the evidence file matches what was attested; it does not prove features came from an untampered binary or that the label is correct. Sample hashes on a public ledger would be dictionary-attackable; salted commitments are future work.
- **Out of scope:** malware acquisition/execution, dynamic analysis, adversarial ML evasion, key management, chain-level attacks (51%/reorg/eclipse/DoS), privacy, public-chain deployment, API/Docker services, deep learning. See `docs/threat_model.md` and §3 of the report.

## 9. Deliverables map

| Deliverable | Location |
|---|---|
| Working prototype | `app/`, `chain/`, `ui/streamlit_app.py` |
| Academic report | `docs/report/report.pdf` (source `report.md`, plus `report.html`) |
| Slides | `docs/slides/AVR_slides.pptx` and `.pdf` (source/outline `slides.md`) |
| Video presentation script | `docs/script.docx` (three presenters; concept, dataset, stack and dashboard visualizations) |
| Dashboard screenshots | `docs/screenshots/` |
| Backup demo video | `docs/demo/AVR_backup_demo.mp4` (+ storyboard `docs/demo/storyboard.md`) |
| Reproducible results | `experiments/results/`, `experiments/figures/`, scripts in `scripts/` |
| Tests | `tests/` (40 passed), `chain/test/` (12 passed) |
| Documentation | `README.md`, `docs/interfaces.md`, `docs/data_card.md`, `docs/evaluation.md`, `docs/threat_model.md`, `docs/demo_script.md`, `docs/demo/storyboard.md`, `docs/slides/slides.md`, `models/model_card.md` |
| Plan and status | `PLAN.md` |

## 10. Team roles and contributions

The plan assigns three workstreams. Fill in names and confirm each member's final contribution before submission.

| Role | Workstream | Main artifacts |
|---|---|---|
| A | Data, ML and detection evaluation | `app/data.py`, `app/ml.py`, `scripts/make_splits.py`, `scripts/train_models.py`, `scripts/evaluate_ml.py`, `scripts/make_fixtures.py`, `models/model_card.md`, ML sections/figures |
| B | Contract, chain client and gas/latency measurement | `chain/contracts/ThreatRegistry.sol`, `chain/test/`, `app/chain.py`, `app/registry_onchain.py`, `scripts/benchmark_systems.py` (on-chain side), contract/security sections |
| C | Evidence, verifier, baseline, dashboard, benchmark, demo | `app/evidence.py`, `app/verify.py`, `app/registry_central.py`, `app/service.py`, `ui/streamlit_app.py`, `scripts/reset_demo.py`, `scripts/tamper_demo.py`, `scripts/make_figures.py`, report assembly, demo video |

All members are responsible for understanding the whole system and the limitations stated above.

## 11. Data citation and licence

This project uses the **BODMAS** dataset:

> L. Yang, A. Ciptadi, I. Laziuk, A. Ahmad, A. Wang, *BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware*, IEEE Security and Privacy Workshops (SPW), 2021. DOI: 10.1109/SPW53761.2021.00020.

BODMAS is distributed by its authors via <https://whyisyoung.github.io/BODMAS/>; the repository is BSD-2-Clause. Raw features and metadata are used for non-commercial coursework only and are not redistributed in this repository. Consult the official page for licence terms before any other use.

## 12. AI-tool-use disclosure

Generative AI assistance was used during development for code drafting, refactoring, test scaffolding, documentation drafting and figure generation. All quantitative results are produced by the scripts in this repository and were verified against saved artifacts; the team is responsible for checking the correctness and wording of all submitted material and should adapt this disclosure to the course's policy.
