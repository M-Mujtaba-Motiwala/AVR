# Interfaces and data contracts (frozen)

This document records the interfaces that connect the contract, the Python client/service, the evidence store and the verifier. It reflects the code as built and tested on 19 December 2026.

## 1. On-chain contract — `ThreatRegistry.sol`

- **Compiler / language:** Solidity `0.8.39` (`^0.8.39`), no imports, no inheritance, no owner/admin, no upgrade proxy, no external calls.
- **Constants:** `QUORUM = 2`, `DETECTOR_COUNT = 3` (both `uint8 public constant`).
- **State:**
  - `mapping(address => bool) public isDetector`
  - `uint8 public detectorCount`
  - `mapping(bytes32 => mapping(address => Attestation)) private _attestations`
  - `mapping(bytes32 => Verdict) private _verdicts`

```solidity
struct Attestation {
    uint8 verdict;         // 0 = benign, 1 = malicious
    uint16 confidenceBps;  // 0..10000
    bytes32 modelId;       // keccak256(utf8(model_id_text))
    bytes32 evidenceHash;  // keccak256(exact canonical evidence JSON bytes)
    uint64 timestamp;      // block.timestamp at attestation
    bool exists;
}

struct Verdict {
    bool finalized;
    uint8 verdict;         // meaningful only when finalized == true
    uint8 maliciousVotes;
    uint8 benignVotes;
    uint64 finalizedAt;    // 0 until finalised
}
```

### 1.1 Constructor

```solidity
constructor(address[] memory detectors)
```

- Requires exactly 3 addresses (`"need 3 detectors"`), each non-zero (`"zero detector"`) and unique (`"duplicate detector"`).
- Registers them in `isDetector` and sets `detectorCount = 3`.
- Deployer retains **no** privileges after construction.

### 1.2 Write function

```solidity
function attest(
    bytes32 sampleHash,
    uint8 verdict,
    uint16 confidenceBps,
    bytes32 modelId,
    bytes32 evidenceHash
) external
```

Checks, in order:

| Check | Revert string |
|---|---|
| `msg.sender` is a registered detector | `not detector` |
| `sampleHash != bytes32(0)` | `zero sample hash` |
| `verdict <= 1` | `invalid verdict` |
| `confidenceBps <= 10000` | `invalid confidence` |
| `modelId != bytes32(0)` | `zero model id` |
| `evidenceHash != bytes32(0)` | `zero evidence hash` |
| no prior attestation by this sender for this sample | `already attested` |

Effects and events:

1. Stores the attestation (including `exists = true`, `timestamp = block.timestamp`).
2. Increments `maliciousVotes` (verdict 1) or `benignVotes` (verdict 0).
3. Emits `AttestationSubmitted(sampleHash, detector, verdict, confidenceBps, modelId, evidenceHash, timestamp)`.
4. If not yet finalised and the same verdict now has ≥ 2 votes: sets `finalized = true`, `verdict`, `finalizedAt = block.timestamp`, and emits `VerdictFinalized(sampleHash, verdict, timestamp)`.
5. Once finalised, further attestations from remaining detectors are stored and emit `AttestationSubmitted` but **cannot change** the final verdict (even if they disagree). A 1–1 split with the third detector absent remains `finalized = false`.

### 1.3 Views

```solidity
function getVerdict(bytes32 sampleHash) external view
    returns (bool finalized, uint8 verdict, uint8 maliciousVotes, uint8 benignVotes, uint64 finalizedAt);

function getAttestation(bytes32 sampleHash, address detector) external view
    returns (bool exists, uint8 verdict, uint16 confidenceBps, bytes32 modelId, bytes32 evidenceHash, uint64 timestamp);
```

`getVerdict` returns zeroed fields when no attestation exists. `verdict` is stored as 0 even when unfinalised, so consumers **must** check `finalized` before interpreting it.

### 1.4 Events

```solidity
event AttestationSubmitted(
    bytes32 indexed sampleHash,
    address indexed detector,
    uint8 verdict,
    uint16 confidenceBps,
    bytes32 modelId,
    bytes32 evidenceHash,
    uint64 timestamp
);

event VerdictFinalized(bytes32 indexed sampleHash, uint8 verdict, uint64 timestamp);
```

### 1.5 Encoding conventions

- `sampleHash` is a 32-byte value: the canonical 64-hex sample identifier (`0x` + 64 hex) decoded to bytes32.
- `modelId` is `keccak256(utf8("lightgbm-v1"))` etc., **not** the ASCII text padded to 32 bytes. `app/config.model_id_bytes32()` implements this; the verifier checks that `keccak256(record.model_id) == on-chain modelId`.
- `confidenceBps` is an integer in `[0, 10000]`: `round(max(p, 1-p) * 10000)` where `p = P(malicious)`.
- `evidenceHash` is the keccak256 digest of the exact bytes stored in the evidence file.

### 1.6 Storage packing (gas/storage accounting)

| Slot | Fields |
|---|---|
| Attestation slot 1 | `verdict` (uint8) + `confidenceBps` (uint16) + `exists` (bool) packed |
| Attestation slot 2 | `modelId` |
| Attestation slot 3 | `evidenceHash` |
| Attestation slot 4 | `timestamp` |
| Verdict slot 1 | `finalized` + `verdict` + `maliciousVotes` + `benignVotes` + `finalizedAt` packed |

The benchmark counts 4 slots × 32 B per attestation + 1 slot × 32 B per sample verdict = **416 B/sample** of EVM storage, excluding logs, receipts and calldata.

## 2. Canonical evidence record (off-chain)

One JSON file per `(sample_hash, detector_id)` at `offchain/evidence/<sample_hash>/<detector_id>.json` (the centralized baseline uses the same layout under `offchain/central/evidence/`).

Example (exact bytes, no whitespace, sorted keys, ASCII):

```json
{"confidence_bps":10000,"detector_id":"lightgbm","feature_source":"BODMAS static feature vector (2381 dims); no binary handled","generated_at":1766125888,"model_id":"lightgbm-v1","p_malicious_bps":10000,"row_index":95145,"sample_sha256":"b71ebc245411c1a0768dc22ee9629338a771c5eb8df02199fec3b617267f6c82","schema_version":1,"threshold_bps":4300,"verdict":1}
```

### 2.1 Schema (all numeric fields are integers)

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int | `1` |
| `sample_sha256` | 64-char lowercase hex | canonical sample ID |
| `row_index` | int | dataset row index (useful for local reproduction; not on-chain) |
| `detector_id` | string | `lightgbm`, `extratrees` or `logreg` |
| `model_id` | string | `lightgbm-v1`, `extratrees-v1` or `logreg-v1` |
| `p_malicious_bps` | int 0..10000 | rounded `P(malicious) * 10000` |
| `threshold_bps` | int 0..10000 | rounded frozen threshold × 10000 (4300, 5060, 8250) |
| `verdict` | 0 or 1 | `1` iff `p_malicious_bps >= threshold_bps` (equivalently `P(malicious) >= threshold`) |
| `confidence_bps` | int 0..10000 | `round(max(p, 1-p) * 10000)` |
| `feature_source` | fixed string | scope statement |
| `generated_at` | Unix seconds (UTC) | evidence creation time |

### 2.2 Canonicalisation and hashing rules

- JSON encoding: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` encoded as UTF-8, **no trailing newline**.
- File bytes are written once and never regenerated with a different timestamp for an existing anchor: `evidence.write_evidence` refuses to overwrite differing bytes (`EvidenceExistsError`), and `service.prepare_evidence` reuses an existing file only when parseable as canonical JSON and consistent with current detections (otherwise `ServiceError` instructs a reset).
- `evidence_hash = "0x" + keccak256(file_bytes).hex()`. Cross-language parity with ethers `keccak256(toUtf8Bytes(json))` is covered by `tests/test_evidence.py::test_hash_matches_node_ethers_keccak`.
- Deterministic regression vector: `test_known_keccak_regression_vector` fixes both the bytes and digest for a sample record (`0xf1ca62a7…12bf78`).

### 2.3 Sample identifier policy

- BODMAS metadata has 134,428 rows with a 64-hex SHA-256 ID; those are used lowercased.
- Seven benign rows carry `VirusShare_<32 hex>` placeholder IDs. For those rows only, the canonical ID is `sha256("bodmas-virusshare-id:" + raw_id)` (domain-separated, deterministic). All 134,435 canonical IDs are unique. The UI and evidence records expose the mapping. See `docs/data_card.md`.

## 3. Off-chain mirrors (SQLite)

Both registries live in `offchain/` and are runtime state (gitignored).

### 3.1 On-chain mirror — `offchain/registry.sqlite` (`app/registry_onchain.py`)

This is a convenience mirror/index, **not** authoritative. The verifier compares it with the chain.

- `samples(sample_hash PK, row_index, finalized, verdict, malicious_votes, benign_votes, finalized_at, updated_at)`
- `attestations(sample_hash, detector_id, row_index, detector_address, verdict, confidence_bps, model_id, evidence_hash, tx_hash, block_number, gas_used, latency_seconds, timestamp, PK(sample_hash, detector_id))`
- Selected API (all accept optional `db_path` for tests): `record_attestation(...)`, `update_summary(...)`, `get_summary(sample_hash)`, `get_attestations(sample_hash)`, `list_samples()`, `force_summary_fields(...)` (used only to simulate tampering), `reset_onchain_state()`.
- Connections are cached per database path; `with _connect(...)` commits/rolls back without closing. `reset_onchain_state()` closes the cached connection and deletes the DB (+ WAL/SHM) and evidence directory.

### 3.2 Centralized baseline — `offchain/central/central.sqlite` (`app/registry_central.py`)

Same logical schema (`samples`, `attestations` without tx/gas fields) but a **single trusted writer** with no independent anchor. Selected API: `record_central_attestation(...)`, `finalize_central(sample_hash, row_index)`, `get_central_summary`, `get_central_attestations`, `admin_alter_verdict(sample_hash, new_verdict)` (simulated silent operator override; updates only `samples.verdict` and leaves attestation rows), `admin_restore_verdict(...)`, `reset_central_state()`.

Persistence settings: `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, one persistent connection per DB path, plus `PRAGMA wal_checkpoint(TRUNCATE)` before DB-size measurement in the benchmark.

## 4. Verifier — `app/verify.py`

### 4.1 `verify_sample(sample_hash, row_index=None, client=None) -> dict`

Returns:

```json
{
  "sample_hash": "...", "row_index": 95145, "ok": true,
  "checks": [{"id": "quorum_rule", "label": "...", "passed": true, "detail": "..."}],
  "issues": [{"code": "...", "detail": "..."}],
  "verified_at": 1766..., "chain": {...}, "offchain_summary": {...},
  "attestations": [...], "evidence_ok_count": 3, "n_onchain_attestations": 3
}
```

`ok == True` iff `issues` is empty. The verifier **fails closed** on any error.

Checks performed:

1. **Chain reachable / contract bytecode exists** (`chain_available`, `chain_read_failed`).
2. **Quorum invariant** (`quorum_rule_mismatch`): stored on-chain tallies match attestation rows, `finalized == (mal or ben >= 2)`, and `verdict` matches the majority verdict.
3. **Evidence presence and hash**: for each on-chain attestation, the file must exist (`missing_evidence`), its bytes' keccak256 must equal on-chain `evidenceHash` (`evidence_hash_mismatch`).
4. **Canonical form and fields** (`non_canonical_evidence`, `evidence_unreadable`, `evidence_field_mismatch`): bytes re-encode identically; `sample_sha256`, `detector_id`, `verdict`, `confidence_bps`, and `keccak256(model_id)` match the on-chain attestation.
5. **Unexpected/unattested evidence** (`unexpected_evidence`, `unattested_evidence`): no extra JSON files in the sample's evidence directory and no evidence file for a detector without an on-chain attestation.
6. **Off-chain summary vs chain** (`missing_offchain_summary`, `offchain_summary_mismatch`): `finalized`, `verdict`, `malicious_votes`, `benign_votes`, `finalized_at` must match `getVerdict`.
7. **Off-chain attestation index vs chain** (`offchain_index_mismatch`): every on-chain attestation has a mirror row with matching `evidence_hash`, `verdict`, `confidence_bps`, `model_id`, and no extra indexed detector exists.

### 4.2 Tamper/restore helpers (demos and tests)

| Function | Effect | Backup |
|---|---|---|
| `tamper_evidence(sample_hash, detector_id)` | changes `p_malicious_bps` to `(old + 137) % 10001` and rewrites canonical JSON; chain untouched | copies original bytes to `offchain/_tamper_backup/evidence/<hash>__<detector>.json` |
| `tamper_delete_evidence(sample_hash, detector_id)` | deletes the evidence file; chain untouched | same backup location |
| `tamper_summary(sample_hash)` | flips off-chain summary verdict (or sets 1 if unfinalised) | backs up summary JSON to `offchain/_tamper_backup/summary/<hash>__summary.json` |
| `tamper_central_verdict(sample_hash)` | calls `admin_alter_verdict` to flip the centralized served verdict | backs up centralized summary to `offchain/_tamper_backup/central/<hash>__central.json` |
| `restore_sample_tamper(sample_hash)` | restores any evidence/summary/central backups for the sample and removes backups | – |
| `tamper_backup_state(sample_hash)` | returns `{"evidence": bool, "summary": bool, "central": bool}` | – |
| `central_baseline_audit(sample_hash)` | returns `{served, attestation_votes, implied_verdict, implied_finalized, inconsistent, note}` computed from the centralized DB; `None` if no record | – |

`central_baseline_audit` is an **external** comparison helper: it exposes that the baseline's served summary contradicts its own attestation rows. The baseline itself has no such check and returns the altered summary unchanged.

## 5. Service API — `app/service.py`

| Function | Description |
|---|---|
| `analyze_sample(row_index)` | loads one BODMAS feature row, runs all three detectors (`ml.detect_one`), returns `{sample, detections, quorum}`. No writes. |
| `prepare_evidence(analysis, detection, root=config.EVIDENCE_DIR)` | returns detection plus `evidence_path`, `evidence_hash`, `evidence_record`, `evidence_reused`. Reuses an identical existing canonical file; raises `ServiceError` on a conflicting or non-canonical file. |
| `prepare_sample_evidence(analysis, root=...)` | list for all three detectors. |
| `attest_sample_onchain(row_index, client=None)` | analysis → evidence → three `attest` transactions from the registered detector accounts → errors and events → mirrors rows/summary → returns `{mode, analysis, sample, evidence, transactions, verdict, attestations, verification, row_index}`. Raises `ServiceError` on chain failure (message includes how many succeeded). |
| `attest_sample_central(row_index)` | same detections/evidence into the centralized DB → finalises summary; returns `{mode, analysis, sample, evidence, attestations, verdict, timings, row_index}`. |
| `unauthorized_attest_probe(sample_hash, client=None)` | attempts `attest` from deployment `unauthorized_account`; returns `{reverted, reason}` (expected `Reverted: not detector`). |
| `duplicate_attest_probe(row_index, detector_index=0, client=None)` | re-submits from an already-attested detector; requires prior attestation; returns `{reverted, reason}` (expected `Reverted: already attested`). |

`ServiceError` is raised for user-facing failures; the Streamlit UI catches it and displays the message.

## 6. Chain client — `app/chain.py`

- `chain_info()` → `{connected, rpc_url, chain_id, block_number, accounts}`; raises `ChainError` if unreachable.
- `deploy_registry(deployer_index=0, detector_indices=None, write_config=True)` → deploys with accounts #1–#3 as detectors, writes `deployments/localhost.json`, returns deployment dict (address, chain_id, deployer, tx, block, gas, latency, `detectors[]` with `slot/detector_id/model_id/display_name/address/account_index`, `unauthorized_account`).
- `load_contract(w3=None, address=None)` → web3 contract instance using the compiled Hardhat artifact `chain/artifacts/contracts/ThreatRegistry.sol/ThreatRegistry.json`; raises `ChainError` if node unreachable or no bytecode at the configured address.
- `attest_onchain(contract, from_address, sample_hash, verdict, confidence_bps, model_id, evidence_hash, client=None)` → estimates gas, sends transaction, waits for receipt, decodes `AttestationSubmitted`/`VerdictFinalized` events, returns tx hash, block, gas used, status, latency, confirmation timings and events; raises `ChainError("Reverted: <reason>")` on contract revert.

`deployments/localhost.json` (generated, gitignored) is the single source of the active contract address and detector account addresses for the Python service, verifier and UI. If the Hardhat node restarts, the old address has no bytecode and `reset_demo.py` must be run again.

## 7. Result artifacts (tracked, under `experiments/results/`)

| File | Produced by | Contents |
|---|---|---|
| `training_summary.json` | `scripts/train_models.py` | validation thresholds, selection details, timings |
| `ml_metrics.json`, `ml_metrics.csv` | `scripts/evaluate_ml.py` | test metrics per detector and quorum, per-model thresholds, confusion counts, disagreement counts |
| `evaluation_summary.json` | `scripts/evaluate_ml.py` | compact headline numbers |
| `benchmark.json`, `benchmark.md`, `benchmark_attestations.csv`, `benchmark_samples.csv` | `scripts/benchmark_systems.py` | systems benchmark per-attestation and per-sample records and summaries |
| `security_checks.json`, `security_checks.md` | `scripts/tamper_demo.py` | T1–T7 detailed observed outcomes |
| `error_analysis.json` | `scripts/make_figures.py` | per-detector FP/FN, overlap distribution, pairwise co-errors, top FN families |
| `experiments/figures/fig_*.png/.pdf` | `scripts/make_figures.py` | report/slide figures |

Runtime logs (`experiments/*.log`) are local run evidence and are gitignored by `*.log`.
