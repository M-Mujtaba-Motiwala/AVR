# Live demo script (target 8:30, cap 10:00)

The demo runs fully offline against the local Hardhat node and the Streamlit dashboard. A backup video is in `docs/demo/`.

## 0. Before the session (do 10–15 minutes early)

```powershell
# Terminal 1 — leave running
cd "E:\OpenCode Projects\Blockchain\chain"
npx hardhat node

# Terminal 2 — clean state and fresh contract
cd "E:\OpenCode Projects\Blockchain"
.\.venv\Scripts\python.exe scripts\reset_demo.py
.\.venv\Scripts\streamlit.exe run ui\streamlit_app.py
```

Checklist:

- [ ] Node log shows `Started HTTP and WebSocket JSON-RPC server at http://127.0.0.1:8545` (chain ID 31337).
- [ ] `reset_demo.py` printed a new contract address; sidebar shows **Local chain: connected · ID 31337**.
- [ ] Browser open at `http://localhost:8501`, zoom ~100–110%, no other tabs needed.
- [ ] Open in a second window (for Q&A/backup): `experiments/results/ml_metrics.csv`, `benchmark.md`, `security_checks.md`, report PDF and slides.
- [ ] Do **not** run `benchmark_systems.py` or `tamper_demo.py` after the pre-demo reset without running `reset_demo.py` again — they reset state and deploy a new contract.
- [ ] If anything looks wrong: run `reset_demo.py` again, press `R`/refresh browser, and restart from a clean state. If the node was restarted, you must run `reset_demo.py` again.
- [ ] Optional: keep `docs\demo\AVR_backup_demo.mp4` paused at 0:00 in a player.

Default fixture (first in dropdown): **row 95145**, true label malicious, family `autoit`, hashes `b71ebc24…`, expected 3/3 malicious votes. Other demo rows: 81647 (benign, 0/3), 61093 (benign, 1/3 → 2-of-3 correct), 42525 (malicious `berbew`, 3/3), 130355 (malicious `wacatac`, 0/3 — honest quorum-error example).

## 1. Timed script

### 0:00–0:30 — Problem (slide 2–3)
"Detectors publish labels that downstream users rely on, but usually through one trusted database. A central operator can silently change a verdict or its evidence; one faulty detector can assert a label without corroboration; and storing full feature vectors on-chain is impractical. We ask whether a small smart-contract registry can give independent detectors a shared, tamper-evident way to publish verdicts with enforced quorum — and what it costs. Blockchain does not make the classifiers more accurate; the contribution is provenance, not accuracy."

### 0:30–1:15 — Architecture (slide 4)
Walk left to right: "Three detectors — LightGBM, ExtraTrees and logistic regression — classify pre-extracted static BODMAS features off-chain. For each sample and detector we write a canonical JSON evidence file and hash exactly those bytes with keccak256. Each detector account calls `attest(sampleHash, verdict, confidenceBps, modelId, evidenceHash)` on the `ThreatRegistry` contract. The contract is fixed to three detector addresses at deployment, has no owner, accepts one attestation per detector per sample, and finalises a verdict when two agree. Full evidence, features and labels stay off-chain; only ~416 bytes of commitments and tallies go on-chain. A fail-closed verifier checks evidence bytes and the off-chain summary against the chain."

### 1:15–2:00 — Detection results (slide 5)
Show `experiments/figures/fig_ml_metrics.png`: "Held-out BODMAS test split, 26,888 samples, thresholds tuned on validation only with an FPR cap of 1%. LightGBM is the best single detector with F1 0.9969, ExtraTrees 0.9915, logistic regression 0.9669. The 2-of-3 quorum reaches F1 0.9943 — slightly below LightGBM, not above. Errors are correlated: every quorum error has at least two detectors wrong, and 43 samples are missed by all three. We show this openly; quorum is an integrity mechanism, not an accuracy upgrade."

### 2:00–4:00 — Demo 1: detect and attest (browser, Tab 1)
1. Point out the selected fixture row 95145: "Ground truth: malicious, family autoit; labels are never given to detectors or stored on-chain."
2. Point at the detector table: three probabilities, thresholds (0.430 / 0.506 / 0.825), verdicts, confidence basis points. "All three vote malicious; quorum projection: 2-of-3 majority."
3. Click **Attest on local chain · 3 transactions**. Wait for the rerun.
4. Point at the red banner: "**MALICIOUS** — 2-of-3 quorum, 3 malicious / 0 benign votes, finalized at …".
5. Scroll to the stored attestation table read back from the contract (`getAttestation`), then **Transactions from this session**: three tx hashes, blocks, gas used, events. "Second transaction emits `VerdictFinalized`; the third is still stored for audit but cannot change the verdict."
6. Expand **Off-chain evidence files and hash commitments** and the green success line: "Verifier recomputed keccak256 of each file, matched fields, and checked the off-chain summary and index against the chain."
7. Optional (if time): click **Attest in centralized baseline** below and say "same detections and evidence, one trusted SQLite writer, no gas."

### 4:00–6:00 — Demo 2: audit and tamper (Tab 2)
Click **2 · Audit & Tamper**. The same hero sample is selected. Show **VERIFICATION PASSED** and the chain-vs-off-chain comparison table.

1. Click **Tamper evidence JSON** → red "Verification failed: `evidence_hash_mismatch` … file keccak256 … != on-chain evidenceHash …". "The on-chain verdict and attestations are untouched; the edit is caught because the file bytes no longer match the anchor."
2. Click **Restore off-chain files** → passes again.
3. Click **Tamper summary verdict** → red `offchain_summary_mismatch`; chain unchanged. Click **Restore off-chain files**.
4. Click **Delete evidence file** → red `missing_evidence`; "fail-closed — the verdict still exists on-chain, but the verifier refuses to pretend the evidence is available." Click **Restore off-chain files**.
5. Under **Contract access-control probes**: click **Attempt attestation from unregistered account** → "Rejected by contract as expected: Reverted: not detector". Click **Attempt duplicate attestation from a detector** → "Rejected … already attested".
6. Under **Centralized baseline comparison** (if the centralized copy exists): click **Tamper centralized verdict** → "Baseline serves BENIGN; its own attestation rows imply malicious; Tampered/inconsistent YES". "A centralized operator changed the served verdict from 1 to 0, and the baseline serves it with no error. Only our external comparison exposes the contradiction." Click **Restore centralized verdict**.
7. Optional second sample for T6/T7 (if time): "We also script T6, one detector lies and is outvoted 2-of-1 leaving dissent on-chain, and T7, third detector offline with a 1–1 split stays unfinalised — safety over liveness. All seven checks pass; see `security_checks.md`."

### 6:00–7:15 — Cost results (slide 6–8)
Show benchmark figure/table (or Tab 3 Evaluation): "N = 50 held-out samples, 25 benign and 25 malicious, on local Hardhat automine; ML inference excluded from both ledger timings. On-chain: mean 396,423 gas per sample — three attestations at roughly 143k, 128k and 125k. Median confirmation 11.2 ms per attestation, median time-to-verdict 31.2 ms, sequential throughput 11.1 samples per second, verdict query 5.9 ms. Centralized SQLite baseline: 0 gas, 0.74 ms writes, 4.4 ms time-to-verdict, 125.7 samples per second, 0.68 ms queries. So on-chain is about 7× slower to verdict and 11× lower throughput on this local setup. Storage: 416 bytes of EVM slots per sample versus 1.1 kB SQLite, with 1.06 kB of evidence shared by both. At an illustrative 20 gwei and $3,000 per ETH that is about $24 per sample — clearly an illustration, not a public-chain measurement."

### 7:15–8:15 — Discussion (slide 9–10)
- "When is blockchain justified here? When independent detector operators and consumers need a shared, non-repudiable record with enforced quorum and no single trusted administrator. For one trusted organisation, a signed append-only database is cheaper. Our benchmark quantifies the price of the stronger trust property."
- "What is the guarantee? Contract-enforced membership, one attestation per detector, majority finalisation, append-only dissent and hash-anchored evidence. Verification fails closed if off-chain evidence is missing or altered."
- "What it is not: this local single-node Hardhat chain is not real decentralisation; we did not test chain-level attacks, key compromise, collusion of two detectors, public-network fees, or adversarial ML. Evidence can be deleted — availability is assumed; content-addressed storage is future work. And the split is random, so high accuracy is in-distribution only."

### 8:15–8:30 — Conclusion
"Three static detectors publish evidence-anchored verdicts to a 2-of-3 quorum registry. Accuracy is unchanged — the quorum does not beat LightGBM — but provenance becomes tamper-evident and the cost is measured: about 396k gas, 31 ms median time-to-verdict and 11 samples per second on a local testbed. Thank you — questions?"

## 2. Q&A cheat-sheet

| Likely question | Short answer |
|---|---|
| Why is the quorum worse than LightGBM? | The two weaker detectors can outvote LightGBM when they agree on an error (67 samples); errors are correlated (130 quorum errors, all with ≥2 wrong detectors). We report it honestly. |
| Why store hashes on-chain at all? | So no single operator can silently alter what each detector attested; the chain enforces membership and 2-of-3 finalisation without an admin. |
| Could an attacker just regenerate evidence? | They can create new bytes, but cannot change the on-chain `evidenceHash` already attested by a registered detector. Evidence is bound to the original attestation. |
| What if evidence is deleted? | Availability attack: the verdict stays on-chain, but the verifier fails closed (`missing_evidence`). IPFS/content-addressed storage is future work. |
| Doesn't a centralized signed log do the same cheaper? | Yes for a single trusted operator. Blockchain pays off when multiple independent parties need a shared rulebook with no trusted admin; we quantify the overhead. |
| Is this decentralised? | No. Local Hardhat single node is a testbed for contract semantics and cost; no public-network or consensus claims. |
| What about privacy of hashes? | Public ledgers would allow dictionary attacks on file hashes; salted/keyed commitments are future work. |
| Why only 3 detectors fixed? | Scope control and a clear 2-of-3 threshold. Dynamic membership needs governance/Sybil resistance, explicitly out of scope. |
| Why random split, not temporal? | Time-boxed scope; random split is optimistic. Temporal evaluation is listed as a limitation and future work. |
| Why is SQLite so fast? | Persistent connection, WAL + `synchronous=NORMAL`, in-process file, no consensus or network; documented in `registry_central.py` and `evaluation.md`. |

## 3. Troubleshooting

| Symptom | Fix |
|---|---|
| Sidebar "Chain unavailable" / `ChainError` | Hardhat node not running or restarted → start node in Terminal 1, then run `reset_demo.py`. If node restarted, old contract address has no code. |
| "Evidence file already exists with different content" / evidence mismatch on first click | State is from an older deployment or a failed run → `python scripts/reset_demo.py`, refresh browser. |
| Sample dropdown shows "no record yet" after attest | The rerun did not complete or you selected a different row; re-select the row / click attest again. |
| Duplicate probe says something other than "already attested" | Sample not yet attested on-chain → attest it first in Tab 1. |
| First attestation click errors after `benchmark_systems.py`/`tamper_demo.py` | Those scripts reset state and deploy a fresh contract; the dashboard holds cached chain state. Refresh the browser page. |
| Browser tab stale after reset | Refresh page; the sidebar should show a new contract address. |
| Port 8501 already in use | `streamlit run ui\streamlit_app.py --server.port 8502` |
| Need a fresh start mid-demo | `python scripts/reset_demo.py`, refresh browser, restart from Tab 1. |

## 4. Backup plan

- **Video:** `docs/demo/AVR_backup_demo.mp4` (≈3–4 minutes) covers Detect & Attest, tamper detection/restore, probes and the result tables. Storyboard in `docs/demo/storyboard.md`.
- **Static artifacts open beforehand:** `experiments/results/security_checks.md`, `experiments/results/benchmark.md`, `experiments/results/ml_metrics.csv`, figures under `experiments/figures/`, report PDF and slides PDF.
- **CLI fallback if Streamlit fails:**
  ```powershell
  .\.venv\Scripts\python.exe scripts\reset_demo.py
  .\.venv\Scripts\python.exe scripts\tamper_demo.py   # 7/7 checks, writes security_checks.md/json
  .\.venv\Scripts\python.exe scripts\benchmark_systems.py
  ```
  Then show the result tables/figures. If the node fails entirely, use the saved artifacts and backup video; do not attempt to start network downloads during the demo.
