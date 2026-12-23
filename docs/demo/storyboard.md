# Backup demo video — storyboard and recording notes

**File:** `docs/demo/AVR_backup_demo.mp4`  
**Duration:** 0:03:21 (200.9 s), 1600×1000, 25 fps, H.264 (High, yuv420p), silent with burned-in captions  
**Source:** a real, unedited Playwright-driven session of the Streamlit dashboard against a fresh local Hardhat deployment (no compositing or mock-ups).  
**Key stills:** `docs/demo/screenshots/` (15 PNGs captured by the same script without the caption overlay).

The video is a **fallback** for the live demo in `docs/demo_script.md`. It runs at a calm pace, shows every tab and ends on the honest takeaway. It is silent, so the caption bar at the bottom of the recording carries the narration; the stills in `docs/demo/screenshots/` can be used in the report or in Q&A.

## 1. Timeline

| Time | Section | On screen | Caption / takeaway | Still |
|---|---|---|---|---|
| 0:00–0:09 | 1 · Detect & Attest (Tab 1) | Dashboard opens on the held-out hero sample (row 95145, malicious `autoit`); three CPU-only detectors score the 2,381 pre-extracted features. Scroll to **Detector results**. | *Three CPU-only detectors score the 2,381 pre-extracted static features off-chain — no binary is used.* | `00_detect_three_detectors.png` (≈0:09) |
| 0:09–0:25 | 1 · Detect & Attest | Detector probabilities/thresholds and quorum projection; click **Attest on local chain · 3 transactions**; wait for the three receipts and the red **MALICIOUS · 2-of-3 quorum** banner. | *Each detector account submits one attestation: verdict, confidence (bps), model ID and evidenceHash.* → *Finalised: MALICIOUS · 2-of-3 quorum · 3 malicious / 0 benign votes.* | `01_attested_onchain_verdict.png` (≈0:25) |
| 0:25–0:32 | 1 · Detect & Attest | **Transactions from this session**: three transaction hashes, blocks, gas used and emitted events. | *3 real Hardhat transactions — one per registered detector. The second transaction emits `VerdictFinalized`; gas and events come from the mined receipts.* | `02_attested_transactions.png` (≈0:32) |
| 0:32–0:42 | 1 · Detect & Attest | Expanded **Off-chain evidence files and hash commitments**; green confirmation that the verifier recomputed each file's `keccak256` and matched the chain fields. | *Off-chain evidence is bound to the chain by keccak256 commitments. Exact canonical-JSON bytes are hashed; only the 32-byte hash is stored on-chain.* | `03_evidence_hashes.png` (≈0:42) |
| 0:42–1:00 | 1 · Detect & Attest | Scroll past **Verified: on-chain quorum state**; caption notes the centralized comparison; click **Attest in centralized baseline**; wait for the served verdict. | *Comparison: write the same detections to the centralized SQLite baseline. One trusted operator, no gas, no independent anchor.* | `04_centralized_attested.png` (≈0:59) |
| 1:00–1:08 | 2 · Audit & Tamper (Tab 2) | Switch to the Audit tab on the same sample; **VERIFICATION PASSED** and chain-vs-off-chain comparison table. | *Verifier recomputes every evidence hash and compares against the chain. The same sample now passes all checks.* | `05_audit_passed.png` (≈1:08) |
| 1:08–1:27 | 2 · Audit & Tamper — evidence edit | Click **Tamper evidence JSON** (flip a probability field) → red **VERIFICATION FAILED**, `evidence_hash_mismatch`; click **Restore off-chain files** → passes again. | *Caught: evidence_hash_mismatch. Verifier fails closed. Recomputed keccak256 of the edited file ≠ the evidenceHash attested on-chain.* → *Restored from local backup — verification passes again.* | `06_tampered_evidence_detected.png` (≈1:21) |
| 1:27–1:46 | 2 · Audit & Tamper — summary edit | Click **Tamper summary verdict** (flip 1 → 0) → red **VERIFICATION FAILED**, `offchain_summary_mismatch`; restore → passes. | *Caught: offchain_summary_mismatch. The chain still says malicious; the verifier refuses to trust the edited summary.* → *Restored — the off-chain summary agrees with the chain again.* | `07_tampered_summary_detected.png` (≈1:40) |
| 1:46–2:05 | 2 · Audit & Tamper — deletion | Click **Delete evidence file** → red **VERIFICATION FAILED**, `missing_evidence`; restore → passes. | *Caught: missing_evidence. The verifier does not pretend the evidence exists. The on-chain verdict still exists.* → *Restored — verification passes again; availability is back.* | `08_deleted_evidence_detected.png` (≈1:58) |
| 2:07–2:28 | 3 · Contract access-control probes | Scroll to **Contract access-control probes**; click **Attempt attestation from unregistered account** → *Rejected by contract as expected: Reverted: not detector*; click **Attempt duplicate attestation from a detector** → *Rejected … Reverted: already attested*. | *Only the three fixed detector addresses are accepted; there is no owner or admin function.* → *The contract enforces exactly one attestation per detector per sample.* | `09_probe_unauthorized_reverts.png` (≈2:19), `10_probe_duplicate_reverts.png` (≈2:28) |
| 2:30–2:48 | 4 · Centralized baseline comparison | Click **Tamper centralized verdict**; the baseline serves BENIGN while its own stored rows imply malicious; external audit marks it **Tampered / inconsistent: YES**; click **Restore centralized verdict**. | *Clients receive BENIGN with no error; only our external audit exposes the contradiction.* → *Nothing in it detected or blocked the operator's silent edit; that is the gap AVR closes.* | `11_centralized_tamper_undetected.png` (≈2:42) |
| 2:48–3:00 | 5 · Evaluation (Tab 3) | Switch to Evaluation; held-out BODMAS detection table read from `experiments/results/`. | *Honest headline: 2-of-3 quorum F1 0.9943 is below LightGBM F1 0.9969 on 26,888 test samples.* | `12_evaluation_ml_metrics.png` (≈2:59) |
| 3:00–3:07 | 5 · Evaluation | Systems benchmark table (N = 50 on-chain vs centralized). | *Local Hardhat automine: 396,423 gas/sample; median time-to-verdict 31.2 ms vs 4.4 ms; 11.1 vs 125.7 samples/s.* | `13_evaluation_benchmark.png` (≈3:07) |
| 3:07–3:15 | 5 · Evaluation | Security and tamper-evidence table T1–T7. | *Security and tamper checks: 7/7 pass. T1–T7 cover unauthorised and duplicate writes, evidence/summary edits, deletion, a lying detector and a 1–1 split.* | `14_evaluation_security_checks.png` (≈3:15) |
| 3:15–3:21 | End card | Holds on the security table with closing caption, then fades out. | *AVR — quorum-attested, evidence-anchored verdict registry. Full report, slides, live demo script and saved results JSON/CSV are in the submission package.* | — |

Timestamps are approximate wall-clock positions in the final MP4 (the first 8.0 s of blank browser startup were trimmed during conversion). The caption bars are injected only for the recording; the saved PNG stills are captured with the overlay hidden.

## 2. What the video demonstrates (mapped to research questions)

| RQ | Video evidence |
|---|---|
| RQ1 — detection | Evaluation tab table read from `ml_metrics.json`; honest quorum F1 0.9943 vs LightGBM 0.9969. The live demo script additionally shows the real quorum-error fixture (row 130355). |
| RQ2 — integrity | T3–T5 tamper/delete/restore of evidence and summary; T1/T2 access-control reverts; centralized baseline operator override exposed only by the external audit; T6/T7 live in `scripts/tamper_demo.py` and `experiments/results/security_checks.md`. |
| RQ3 — cost | Benchmark table in Tab 3: 396,423 gas/sample; median time-to-verdict 31.2 ms vs 4.4 ms; 11.1 vs 125.7 samples/s; query and storage rows. |

## 3. How it was recorded (and how to re-record)

`scripts/record_demo.py` starts its own Streamlit server on port 8503 with a fresh browser context (system Microsoft Edge via Playwright, 1600×1000), injects a bottom caption bar and an amber pointer halo **for the recording only**, captures the 15 overlay-free stills, closes the context to finalise the WebM, trims the blank startup segment by detecting the first scene change, and converts to H.264 MP4 with `imageio-ffmpeg` (`libx264`, CRF 22, yuv420p, `+faststart`, 25 fps, no audio).

Preconditions: Hardhat node running on `http://127.0.0.1:8545` (chain ID 31337); a clean registry state.

```powershell
cd "E:\OpenCode Projects\Blockchain"
.\.venv\Scripts\python.exe scripts\reset_demo.py
.\.venv\Scripts\python.exe scripts\record_demo.py
```

Recording helpers (`playwright`, `imageio-ffmpeg`) are local build tools only and are not required to run the prototype. If the node has restarted, run `reset_demo.py` again first. A failed run can simply be repeated; the script clears old screenshots and any previous `AVR_backup_demo.*` before recording.

## 4. State after this recording

The committed video was recorded against fresh contract `0xc6e7DF5E7b4f2A278906862b61205850344D4e7d` (deployment block 525). Like the live demo, the recording is not a read-only operation: it leaves the **hero sample row 95145** attested on-chain (3/3 malicious, finalised) and recorded in the centralized baseline, with every tamper/restore test restored and verification passing. It does **not** snapshot the chain.

Before presenting the live dashboard (or re-recording), reset to a pristine state:

```powershell
.\.venv\Scripts\python.exe scripts\reset_demo.py
```

`reset_demo.py` clears both registries, evidence files, tamper backups and deploys a new `ThreatRegistry`. Refresh the browser afterwards. The recorded video itself is unaffected by later resets.

## 5. Known caveats

- **Silent video.** There is no voice track or background audio; narration is the burned-in caption bar. If a spoken backup is required, narrate from the table above while playing it.
- **Local testbed numbers.** Latency/throughput figures are from local Hardhat automine and an in-process SQLite baseline; the fee conversion in the slides is illustrative only.
- **No T6/T7 footage.** The video covers T1–T5 live, plus the evaluation table confirming all 7/7 checks. T6 (rogue detector outvoted 2-of-1) and T7 (1–1 split unfinalised) are scripted in `scripts/tamper_demo.py` and documented in `experiments/results/security_checks.md`.
- **Pre-trim first 8 s.** The Playwright WebM included browser-startup frames before the dashboard loaded; those were removed. Scene-change detection also appears in the recording log if the recording is re-run.
- **Deployment address drift.** The address above belongs to the recording run. Any later `reset_demo.py`, benchmark or tamper run deploys a different address, which is expected; the video shows the address only as on-screen session context.
