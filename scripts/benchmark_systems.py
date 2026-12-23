"""Systems benchmark: on-chain registry vs otherwise identical centralized registry.

Protocol (see docs/evaluation.md):
  * N held-out benchmark fixtures (default 50: 25 benign + 25 malicious), same order both modes
  * local Hardhat node, automine, sequential submissions from three detector accounts
  * metrics: gas, confirmation/write latency, time-to-verdict, throughput, query latency, storage
  * detection inference and evidence preparation happen before timing so local ledger
    overhead is reported separately from common ML work

Running this script resets both registries and deploys a fresh contract.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import chain, config, data, registry_central, registry_onchain, service  # noqa: E402

QUERY_REPEATS = 25
HYPOTHETICAL_GAS_PRICE_GWEI = 20.0
HYPOTHETICAL_ETH_USD = 3000.0
EVM_STORAGE_BYTES_PER_ATTESTATION = 128  # verdict+confidence, modelId, evidenceHash, timestamp+exists => 4 slots
EVM_STORAGE_BYTES_PER_VERDICT = 32  # finalized, verdict, tallies, finalizedAt => 1 slot


def dist(values: list[float] | np.ndarray) -> dict[str, Any]:
    arr = np.asarray(list(values), dtype=float)
    if arr.size == 0:
        return {"n": 0, "mean": None, "median": None, "p95": None, "min": None, "max": None}
    return {
        "n": int(arr.size),
        "mean": float(np.mean(arr)),
        "median": float(np.median(arr)),
        "p95": float(np.percentile(arr, 95)),
        "min": float(np.min(arr)),
        "max": float(np.max(arr)),
    }


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _clear_backups() -> None:
    import shutil

    backup = config.OFFCHAIN_DIR / "_tamper_backup"
    if backup.exists():
        shutil.rmtree(backup)


def sqlite_total_bytes(db_path: Path) -> int:
    """Total bytes of a SQLite database including WAL/SHM sidecar files."""
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            total += p.stat().st_size
    return total


def checkpoint_central() -> None:
    """Flush the SQLite WAL so storage measurements include all committed rows."""
    conn = registry_central._connect()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def load_fixtures(n_override: int | None) -> list[dict[str, Any]]:
    if not config.DEMO_FIXTURES_PATH.exists():
        raise SystemExit("Missing fixture file. Run: python scripts/make_fixtures.py")
    fixtures = json.loads(config.DEMO_FIXTURES_PATH.read_text(encoding="utf-8"))
    samples = fixtures["benchmark"]["samples"]
    if n_override is not None:
        if n_override < 1:
            raise SystemExit("--n must be positive")
        samples = samples[:n_override]
    if not samples:
        raise SystemExit("Benchmark fixture list is empty.")
    return samples


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n", type=int, default=None, help="Use the first N benchmark fixtures (default: all 50)")
    parser.add_argument("--no-reset", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    config.ensure_dirs()
    if not config.MODEL_META_PATH.exists():
        raise SystemExit("Models not trained. Run: python scripts/train_models.py")
    samples = load_fixtures(args.n)
    n = len(samples)
    log(f"Benchmark N={n} samples on local Hardhat node")

    # Fresh state for both registries.
    registry_onchain.reset_onchain_state()
    registry_central.reset_central_state()
    _clear_backups()
    deployment = chain.deploy_registry()
    contract = chain.load_contract()
    w3 = chain._w3()
    log(f"Deployed fresh ThreatRegistry at {deployment['address']}")

    # Common ML work: infer and create evidence before timing ledger operations.
    t_ml = time.perf_counter()
    analyses: list[dict[str, Any]] = []
    onchain_evidence: list[list[dict[str, Any]]] = []
    central_evidence: list[list[dict[str, Any]]] = []
    detection_latencies: list[float] = []
    for s in samples:
        t_det = time.perf_counter()
        analysis = service.analyze_sample(int(s["row_index"]))
        detection_latencies.append(time.perf_counter() - t_det)
        analyses.append(analysis)
        onchain_evidence.append(service.prepare_sample_evidence(analysis, root=config.EVIDENCE_DIR))
        central_evidence.append(service.prepare_sample_evidence(analysis, root=config.CENTRAL_EVIDENCE_DIR))
    ml_prep_seconds = time.perf_counter() - t_ml
    log(f"Prepared detections + evidence for {n} samples in {ml_prep_seconds:.2f}s (excluded from ledger timings)")

    started_at_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    onchain_att_rows: list[dict[str, Any]] = []
    onchain_sample_rows: list[dict[str, Any]] = []
    onchain_sample_gas: list[int] = []
    onchain_ttv: list[float] = []
    onchain_gas_all: list[int] = []
    onchain_gas_by_position: dict[int, list[int]] = {0: [], 1: [], 2: []}
    onchain_gas_finalizing: list[int] = []
    onchain_gas_nonfinalizing: list[int] = []
    onchain_conf_by_position: dict[int, list[float]] = {0: [], 1: [], 2: []}
    onchain_events_finalized = 0
    observed_gas_prices: list[int] = []

    log("Running on-chain benchmark pass...")
    t_pass_on_chain = time.perf_counter()
    for i, (sample, analysis, bundle) in enumerate(zip(samples, analyses, onchain_evidence)):
        row_index = int(sample["row_index"])
        sample_hash = analysis["sample"]["sample_hash"]
        t_sample = time.perf_counter()
        t_first_send: float | None = None
        t_finalized_elapsed: float | None = None
        sample_gas = 0
        for pos, (det, ev) in enumerate(zip(analysis["detections"], bundle)):
            det_cfg = deployment["detectors"][pos]
            tx = chain.attest_onchain(
                contract=contract,
                from_address=det_cfg["address"],
                sample_hash=sample_hash,
                verdict=det["verdict"],
                confidence_bps=det["confidence_bps"],
                model_id=det["model_id"],
                evidence_hash=ev["evidence_hash"],
                client=w3,
            )
            if pos == 0:
                t_first_send = tx["send_perf_counter"]
            finalizing = any(e["event"] == "VerdictFinalized" for e in tx["events"])
            if finalizing and t_finalized_elapsed is None:
                # Exact monotonic timestamps: first attestation send -> finalising receipt.
                assert t_first_send is not None
                t_finalized_elapsed = tx["receipt_perf_counter"] - t_first_send
            sample_gas += tx["gas_used"]
            onchain_gas_all.append(tx["gas_used"])
            onchain_gas_by_position[pos].append(tx["gas_used"])
            onchain_conf_by_position[pos].append(tx["confirmation_seconds"])
            (onchain_gas_finalizing if finalizing else onchain_gas_nonfinalizing).append(tx["gas_used"])
            if tx.get("effective_gas_price"):
                observed_gas_prices.append(int(tx["effective_gas_price"]))
            registry_onchain.record_attestation(
                sample_hash=sample_hash,
                row_index=row_index,
                detector_id=det["detector_id"],
                detector_address=det_cfg["address"],
                verdict=det["verdict"],
                confidence_bps=det["confidence_bps"],
                model_id=det["model_id"],
                evidence_hash=ev["evidence_hash"],
                tx_hash=tx["tx_hash"],
                block_number=tx["block_number"],
                gas_used=tx["gas_used"],
                latency_seconds=tx["latency_seconds"],
                timestamp=service._event_timestamp(tx),
            )
            onchain_att_rows.append(
                {
                    "mode": "onchain",
                    "sample_index": i,
                    "row_index": row_index,
                    "position": pos,
                    "detector_id": det["detector_id"],
                    "ledger_latency_seconds": tx["latency_seconds"],
                    "confirmation_seconds": tx["confirmation_seconds"],
                    "gas_used": tx["gas_used"],
                    "finalizing_tx": finalizing,
                    "tx_hash": tx["tx_hash"],
                    "block_number": tx["block_number"],
                }
            )
        tx_pass_elapsed = time.perf_counter() - t_sample
        chain_verdict = chain.get_verdict(contract, sample_hash)
        if not chain_verdict["finalized"]:
            raise RuntimeError(f"Benchmark sample {i} was not finalised after three attestations.")
        registry_onchain.update_summary(
            sample_hash=sample_hash,
            row_index=row_index,
            finalized=chain_verdict["finalized"],
            verdict=chain_verdict["verdict"],
            malicious_votes=chain_verdict["malicious_votes"],
            benign_votes=chain_verdict["benign_votes"],
            finalized_at=chain_verdict["finalized_at"],
        )
        if t_finalized_elapsed is None:
            t_finalized_elapsed = tx_pass_elapsed
        onchain_events_finalized += 1
        onchain_ttv.append(float(t_finalized_elapsed))
        onchain_sample_gas.append(sample_gas)
        evidence_bytes_sample = sum(len(Path(ev["evidence_path"]).read_bytes()) for ev in bundle)
        onchain_sample_rows.append(
            {
                "mode": "onchain",
                "sample_index": i,
                "row_index": row_index,
                "sample_hash": sample_hash,
                "true_label": int(sample["true_label"]),
                "verdict": chain_verdict["verdict"],
                "finalized": True,
                "malicious_votes": chain_verdict["malicious_votes"],
                "benign_votes": chain_verdict["benign_votes"],
                "gas_total": sample_gas,
                "ttv_seconds": float(t_finalized_elapsed),
                "sample_pass_seconds": tx_pass_elapsed,
                "evidence_bytes_sample": evidence_bytes_sample,
            }
        )
    onchain_pass_seconds = time.perf_counter() - t_pass_on_chain
    log(f"On-chain pass: {onchain_pass_seconds:.2f}s ({n / onchain_pass_seconds:.2f} samples/s)")

    # On-chain query latency (eth_call) after all writes.
    log("Measuring on-chain view query latency...")
    onchain_query_latencies: list[float] = []
    for sample, analysis in zip(samples, analyses):
        sample_hash = analysis["sample"]["sample_hash"]
        for _ in range(QUERY_REPEATS):
            t0 = time.perf_counter()
            v = chain.get_verdict(contract, sample_hash)
            onchain_query_latencies.append(time.perf_counter() - t0)
            if not v["finalized"]:
                raise RuntimeError("Expected a finalised verdict during query benchmark.")

    # ------------------------------------------------------------------ centralized
    central_att_rows: list[dict[str, Any]] = []
    central_sample_rows: list[dict[str, Any]] = []
    central_att_latencies: list[float] = []
    central_by_position: dict[int, list[float]] = {0: [], 1: [], 2: []}
    central_finalize_latencies: list[float] = []
    central_ttv: list[float] = []

    log("Running centralized baseline pass...")
    checkpoint_central()
    empty_central_db_bytes = sqlite_total_bytes(config.CENTRAL_SQLITE)
    t_pass_central = time.perf_counter()
    for i, (sample, analysis, bundle) in enumerate(zip(samples, analyses, central_evidence)):
        row_index = int(sample["row_index"])
        sample_hash = analysis["sample"]["sample_hash"]
        t_sample = time.perf_counter()
        for pos, (det, ev) in enumerate(zip(analysis["detections"], bundle)):
            det_cfg = deployment["detectors"][pos]
            timestamp = int(time.time())
            t0 = time.perf_counter()
            registry_central.record_central_attestation(
                sample_hash=sample_hash,
                row_index=row_index,
                detector_id=det["detector_id"],
                detector_address=det_cfg["address"],
                verdict=det["verdict"],
                confidence_bps=det["confidence_bps"],
                model_id=det["model_id"],
                evidence_hash=ev["evidence_hash"],
                timestamp=timestamp,
            )
            write_latency = time.perf_counter() - t0
            central_att_latencies.append(write_latency)
            central_by_position[pos].append(write_latency)
            central_att_rows.append(
                {
                    "mode": "centralized",
                    "sample_index": i,
                    "row_index": row_index,
                    "position": pos,
                    "detector_id": det["detector_id"],
                    "ledger_latency_seconds": write_latency,
                    "confirmation_seconds": write_latency,
                    "gas_used": 0,
                    "finalizing_tx": False,
                    "tx_hash": "",
                    "block_number": 0,
                }
            )
        t0 = time.perf_counter()
        summary = registry_central.finalize_central(sample_hash, row_index)
        fin_latency = time.perf_counter() - t0
        central_finalize_latencies.append(fin_latency)
        ttv = time.perf_counter() - t_sample
        central_ttv.append(ttv)
        assert summary is not None and summary["finalized"]
        evidence_bytes_sample = sum(len(Path(ev["evidence_path"]).read_bytes()) for ev in bundle)
        central_sample_rows.append(
            {
                "mode": "centralized",
                "sample_index": i,
                "row_index": row_index,
                "sample_hash": sample_hash,
                "true_label": int(sample["true_label"]),
                "verdict": summary["verdict"],
                "finalized": True,
                "malicious_votes": summary["malicious_votes"],
                "benign_votes": summary["benign_votes"],
                "gas_total": 0,
                "ttv_seconds": ttv,
                "sample_pass_seconds": ttv,
                "evidence_bytes_sample": evidence_bytes_sample,
            }
        )
    central_pass_seconds = time.perf_counter() - t_pass_central
    log(f"Centralized pass: {central_pass_seconds:.2f}s ({n / central_pass_seconds:.2f} samples/s)")

    # Centralized served-verdict query latency.
    central_query_latencies: list[float] = []
    for sample, analysis in zip(samples, analyses):
        sample_hash = analysis["sample"]["sample_hash"]
        for _ in range(QUERY_REPEATS):
            t0 = time.perf_counter()
            summary = registry_central.get_central_summary(sample_hash)
            central_query_latencies.append(time.perf_counter() - t0)
            if summary is None or not summary["finalized"]:
                raise RuntimeError("Expected a finalized centralized summary during query benchmark.")

    checkpoint_central()
    central_db_bytes = sqlite_total_bytes(config.CENTRAL_SQLITE)
    central_wal_bytes = (
        os.path.getsize(str(config.CENTRAL_SQLITE) + "-wal")
        if os.path.exists(str(config.CENTRAL_SQLITE) + "-wal")
        else 0
    )
    central_db_incremental_bytes = max(0, central_db_bytes - empty_central_db_bytes)

    # Verify all on-chain benchmark samples with the off-chain verifier (sanity check).
    failed_verify = 0
    for sample, analysis in zip(samples, analyses):
        res = verify_ok(analysis["sample"]["sample_hash"], int(sample["row_index"]), contract, w3)
        if not res:
            failed_verify += 1
    if failed_verify:
        log(f"WARNING: {failed_verify} benchmark samples failed off-chain verification")

    sample_pass_onchain = [r["sample_pass_seconds"] for r in onchain_sample_rows]
    evidence_att_bytes = [Path(ev["evidence_path"]).stat().st_size for bundle in onchain_evidence for ev in bundle]
    evidence_sample_bytes = [r["evidence_bytes_sample"] for r in onchain_sample_rows]
    gas_per_sample = [float(g) for g in onchain_sample_gas]
    hypo_eth = float(np.mean(gas_per_sample)) * HYPOTHETICAL_GAS_PRICE_GWEI * 1e-9
    hypo_usd = hypo_eth * HYPOTHETICAL_ETH_USD

    bytecode_bytes = len(bytes.fromhex(str(config.load_artifact()["bytecode"]).removeprefix("0x")))
    deployed = str(config.load_artifact().get("deployedBytecode", ""))
    deployed_bytes = len(bytes.fromhex(deployed.removeprefix("0x"))) if deployed.startswith("0x") else None

    hardhat_version = None
    try:
        hardhat_version = json.loads(
            (config.CHAIN_DIR / "node_modules" / "hardhat" / "package.json").read_text(encoding="utf-8")
        )["version"]
    except Exception:
        pass

    out: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "started_at": started_at_iso,
        "n_samples": n,
        "sample_selection": {
            "source": "data/fixtures/demo_samples.json benchmark section",
            "benign": int(sum(1 for s in samples if int(s["true_label"]) == 0)),
            "malicious": int(sum(1 for s in samples if int(s["true_label"]) == 1)),
            "order": "deterministic fixture order, identical for both modes",
        },
        "environment": {
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "numpy": np.__version__,
            "cpu_logical_cores": os.cpu_count(),
            "hardhat": hardhat_version,
            "solidity": "0.8.39",
            "web3_py": __import__("web3").__version__,
            "chain_id": deployment["chain_id"],
            "rpc_url": deployment["rpc_url"],
            "contract_address": deployment["address"],
            "automine": True,
            "deployment_gas_used": deployment["deployment_gas_used"],
            "contract_creation_bytecode_bytes": bytecode_bytes,
            "contract_deployed_bytecode_bytes": deployed_bytes,
        },
        "protocol": {
            "quorum": "2-of-3",
            "attestations_per_sample": 3,
            "query_repeats_per_sample": QUERY_REPEATS,
            "ml_and_evidence_preparation_seconds": ml_prep_seconds,
            "detection_latency_seconds_incl_evidence_excluded": dist(detection_latencies),
            "note": (
                "ML inference and evidence preparation are performed before timing in both modes. "
                "On-chain confirmation_seconds is measured from RPC send to mined receipt; "
                "latency_seconds also includes eth_estimateGas. Centralized writes are local SQLite transactions. "
                "Throughput covers the whole sequential pass including service mirror updates and final reads. "
                "Hardhat automine is a single-node local testbed, not a public network."
            ),
        },
        "onchain": {
            "transactions": 3 * n,
            "finalized_samples": onchain_events_finalized,
            "attestation_gas": {
                "overall": dist(onchain_gas_all),
                "by_position": [
                    {
                        "position": pos + 1,
                        "label": ["first", "second", "third"][pos],
                        "gas_used": dist(onchain_gas_by_position[pos]),
                    }
                    for pos in range(3)
                ],
                "finalizing_tx": dist(onchain_gas_finalizing),
                "non_finalizing_tx": dist(onchain_gas_nonfinalizing),
            },
            "gas_per_sample": dist(gas_per_sample),
            "confirmation_latency_seconds": {
                "overall": dist([r["confirmation_seconds"] for r in onchain_att_rows]),
                "including_gas_estimate": dist([r["ledger_latency_seconds"] for r in onchain_att_rows]),
                "by_position": [
                    {
                        "position": pos + 1,
                        "label": ["first", "second", "third"][pos],
                        "confirmation_seconds": dist(onchain_conf_by_position[pos]),
                    }
                    for pos in range(3)
                ],
            },
            "time_to_verdict_seconds": dist(onchain_ttv),
            "sample_pass_seconds": dist(sample_pass_onchain),
            "sequential_pass_seconds": onchain_pass_seconds,
            "throughput_samples_per_second": n / onchain_pass_seconds,
            "query_latency_seconds": {
                "method": "ThreatRegistry.getVerdict eth_call on local node",
                "n_calls": len(onchain_query_latencies),
                "latency": dist(onchain_query_latencies),
            },
            "storage": {
                "evm_storage_bytes_per_attestation": EVM_STORAGE_BYTES_PER_ATTESTATION,
                "evm_storage_bytes_per_verdict": EVM_STORAGE_BYTES_PER_VERDICT,
                "evm_storage_bytes_per_sample": 3 * EVM_STORAGE_BYTES_PER_ATTESTATION + EVM_STORAGE_BYTES_PER_VERDICT,
                "storage_basis": "Solidity struct packing: 4 slots per Attestation + 1 slot per Verdict; excludes logs/receipts",
                "offchain_evidence_bytes_per_attestation": dist(evidence_att_bytes),
                "offchain_evidence_bytes_per_sample": dist(evidence_sample_bytes),
            },
            "hypothetical_fee": {
                "assumption_gas_price_gwei": HYPOTHETICAL_GAS_PRICE_GWEI,
                "assumption_eth_usd": HYPOTHETICAL_ETH_USD,
                "mean_gas_per_sample": float(np.mean(gas_per_sample)),
                "mean_eth_per_sample": hypo_eth,
                "mean_usd_per_sample": hypo_usd,
                "usd_per_1000_samples": hypo_usd * 1000.0,
                "disclaimer": "Illustrative converted cost only; local Hardhat fees are not real public-chain fees.",
                "observed_local_effective_gas_price_wei_mean": (
                    float(np.mean(observed_gas_prices)) if observed_gas_prices else None
                ),
            },
        },
        "centralized": {
            "registry": "single trusted operator, SQLite summary/attestations",
            "attestation_write_latency_seconds": {
                "overall": dist(central_att_latencies),
                "by_position": [
                    {
                        "position": pos + 1,
                        "label": ["first", "second", "third"][pos],
                        "latency_seconds": dist(central_by_position[pos]),
                    }
                    for pos in range(3)
                ],
            },
            "finalize_write_latency_seconds": dist(central_finalize_latencies),
            "time_to_verdict_seconds": dist(central_ttv),
            "sequential_pass_seconds": central_pass_seconds,
            "throughput_samples_per_second": n / central_pass_seconds,
            "query_latency_seconds": {
                "method": "SQLite SELECT of served verdict summary row",
                "n_calls": len(central_query_latencies),
                "latency": dist(central_query_latencies),
            },
            "storage": {
                "gas_used": 0,
                "sqlite_db_bytes_empty_schema": empty_central_db_bytes,
                "sqlite_db_bytes_after_including_wal": central_db_bytes,
                "sqlite_db_bytes_after_main_file": os.path.getsize(config.CENTRAL_SQLITE),
                "sqlite_wal_bytes_after": central_wal_bytes,
                "sqlite_db_incremental_bytes_total": central_db_incremental_bytes,
                "sqlite_db_incremental_bytes_per_sample": central_db_incremental_bytes / n,
                "storage_basis": "SQLite main database + WAL + SHM after PRAGMA wal_checkpoint(TRUNCATE); empty-schema size subtracted",
                "offchain_evidence_bytes_per_attestation": dist(evidence_att_bytes),
                "offchain_evidence_bytes_per_sample": dist(evidence_sample_bytes),
            },
        },
        "verification_sanity_check": {"failed": failed_verify, "checked": n},
    }
    on_med_ttv = out["onchain"]["time_to_verdict_seconds"]["median"]
    cen_med_ttv = out["centralized"]["time_to_verdict_seconds"]["median"]
    on_thr = out["onchain"]["throughput_samples_per_second"]
    cen_thr = out["centralized"]["throughput_samples_per_second"]
    out["comparison"] = {
        "onchain_vs_central_median_ttv_ratio": (on_med_ttv / cen_med_ttv) if cen_med_ttv else None,
        "central_vs_onchain_throughput_ratio": (cen_thr / on_thr) if on_thr else None,
        "onchain_mean_gas_per_sample": float(np.mean(gas_per_sample)),
        "central_gas_per_sample": 0,
        "onchain_query_median_vs_central_query_median_ratio": (
            out["onchain"]["query_latency_seconds"]["latency"]["median"]
            / out["centralized"]["query_latency_seconds"]["latency"]["median"]
            if out["centralized"]["query_latency_seconds"]["latency"]["median"]
            else None
        ),
    }

    # Write JSON, CSVs and a markdown summary table.
    (config.RESULTS_DIR / "benchmark.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
        with path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in rows:
                writer.writerow({k: row.get(k, "") for k in fieldnames})

    write_csv(
        config.RESULTS_DIR / "benchmark_attestations.csv",
        onchain_att_rows + central_att_rows,
        [
            "mode",
            "sample_index",
            "row_index",
            "position",
            "detector_id",
            "ledger_latency_seconds",
            "confirmation_seconds",
            "gas_used",
            "finalizing_tx",
            "tx_hash",
            "block_number",
        ],
    )
    write_csv(
        config.RESULTS_DIR / "benchmark_samples.csv",
        onchain_sample_rows + central_sample_rows,
        [
            "mode",
            "sample_index",
            "row_index",
            "sample_hash",
            "true_label",
            "verdict",
            "finalized",
            "malicious_votes",
            "benign_votes",
            "gas_total",
            "ttv_seconds",
            "sample_pass_seconds",
            "evidence_bytes_sample",
        ],
    )

    def fnum(x: float | None, digits: int = 2) -> str:
        return "n/a" if x is None else f"{x:,.{digits}f}"

    md = [
        "# Systems benchmark results",
        "",
        f"- Generated: {out['generated_at']}",
        f"- N = {n} held-out samples ({out['sample_selection']['benign']} benign, {out['sample_selection']['malicious']} malicious)",
        f"- Local Hardhat chain ID {deployment['chain_id']}, automine, contract `{deployment['address']}`",
        f"- Environment: {out['environment']['platform']}, Python {out['environment']['python']}, Hardhat {hardhat_version}, web3.py {out['environment']['web3_py']}",
        "",
        "| Metric | On-chain (AVR) | Centralized baseline |",
        "|---|---:|---:|",
        f"| Gas per sample (mean) | {fnum(out['onchain']['gas_per_sample']['mean'])} | 0 |",
        f"| Confirmation/write latency per attestation, median (ms) | {fnum(out['onchain']['confirmation_latency_seconds']['overall']['median']*1000)} | {fnum(out['centralized']['attestation_write_latency_seconds']['overall']['median']*1000)} |",
        f"| Confirmation/write latency per attestation, p95 (ms) | {fnum(out['onchain']['confirmation_latency_seconds']['overall']['p95']*1000)} | {fnum(out['centralized']['attestation_write_latency_seconds']['overall']['p95']*1000)} |",
        f"| Time-to-verdict, median (ms) | {fnum(on_med_ttv*1000)} | {fnum(cen_med_ttv*1000)} |",
        f"| Time-to-verdict, p95 (ms) | {fnum(out['onchain']['time_to_verdict_seconds']['p95']*1000)} | {fnum(out['centralized']['time_to_verdict_seconds']['p95']*1000)} |",
        f"| Sequential throughput (samples/s) | {fnum(on_thr)} | {fnum(cen_thr)} |",
        f"| Verdict query latency, median (ms) | {fnum(out['onchain']['query_latency_seconds']['latency']['median']*1000, 3)} | {fnum(out['centralized']['query_latency_seconds']['latency']['median']*1000, 3)} |",
        f"| Verdict query latency, p95 (ms) | {fnum(out['onchain']['query_latency_seconds']['latency']['p95']*1000, 3)} | {fnum(out['centralized']['query_latency_seconds']['latency']['p95']*1000, 3)} |",
        f"| On-chain EVM storage per sample (bytes) | {out['onchain']['storage']['evm_storage_bytes_per_sample']} | 0 (no chain) |",
        f"| Off-chain evidence per sample, mean (bytes) | {fnum(out['onchain']['storage']['offchain_evidence_bytes_per_sample']['mean'], 1)} | {fnum(out['centralized']['storage']['offchain_evidence_bytes_per_sample']['mean'], 1)} |",
        f"| Registry DB size per sample (bytes) | fixed contract storage | {fnum(out['centralized']['storage']['sqlite_db_incremental_bytes_per_sample'], 1)} |",
        "",
        "## Gas by position and finalisation",
        "",
        "| Attestation position | n | Mean gas | Median gas |",
        "|---|---:|---:|---:|",
    ]
    for item in out["onchain"]["attestation_gas"]["by_position"]:
        md.append(
            f"| {item['label']} | {item['gas_used']['n']} | {fnum(item['gas_used']['mean'])} | {fnum(item['gas_used']['median'])} |"
        )
    md += [
        "",
        f"- Finalising transaction mean gas: {fnum(out['onchain']['attestation_gas']['finalizing_tx']['mean'])} (n={out['onchain']['attestation_gas']['finalizing_tx']['n']})",
        f"- Non-finalising transaction mean gas: {fnum(out['onchain']['attestation_gas']['non_finalizing_tx']['mean'])} (n={out['onchain']['attestation_gas']['non_finalizing_tx']['n']})",
        "",
        "## Notes",
        "",
        "- ML inference and evidence preparation were completed before timing and are excluded from ledger metrics.",
        "- Throughput is the full sequential pass (three attestations, mirror updates, final read) divided by N.",
        "- On-chain storage counts packed EVM storage slots only (4 per attestation + 1 per verdict); logs, receipts and calldata are excluded.",
        f"- Hypothetical public-chain cost at {HYPOTHETICAL_GAS_PRICE_GWEI:g} gwei and ${HYPOTHETICAL_ETH_USD:,.0f}/ETH: ${fnum(hypo_usd, 4)} per sample, ${fnum(hypo_usd*1000, 2)} per 1,000 samples. Illustrative only.",
        "- This is a single-node local Hardhat testbed. It is not a public-network latency, fee, decentralisation or reorg-resistance measurement.",
        f"- Verifier sanity check: {n - failed_verify}/{n} samples verified after benchmark.",
    ]
    (config.RESULTS_DIR / "benchmark.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    log("Benchmark complete.")
    log(f"  On-chain: gas/sample mean={out['onchain']['gas_per_sample']['mean']:.1f}, "
        f"TTV median={on_med_ttv*1000:.2f} ms, throughput={on_thr:.2f} samples/s")
    log(f"  Central : write median={out['centralized']['attestation_write_latency_seconds']['overall']['median']*1000:.3f} ms, "
        f"TTV median={cen_med_ttv*1000:.2f} ms, throughput={cen_thr:.2f} samples/s")
    log(f"  Wrote benchmark.json, benchmark.md, benchmark_attestations.csv, benchmark_samples.csv in {config.RESULTS_DIR}")


def verify_ok(sample_hash: str, row_index: int, contract: Any, w3: Any) -> bool:
    from app import verify

    # verify_sample opens its own contract by address; pass the client so it reuses the node.
    res = verify.verify_sample(sample_hash, row_index=row_index, client=w3)
    return bool(res["ok"])


if __name__ == "__main__":
    main()
