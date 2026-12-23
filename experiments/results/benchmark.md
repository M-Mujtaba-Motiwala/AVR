# Systems benchmark results

- Generated: 2026-12-18T20:39:58Z
- N = 50 held-out samples (25 benign, 25 malicious)
- Local Hardhat chain ID 31337, automine, contract `0xa513E6E4b8f2a923D98304ec87F64353C4D5C853`
- Environment: Windows-10-10.0.19045-SP0, Python 3.13.2, Hardhat 3.25.0, web3.py 8.0.0

| Metric | On-chain (AVR) | Centralized baseline |
|---|---:|---:|
| Gas per sample (mean) | 396,423.06 | 0 |
| Confirmation/write latency per attestation, median (ms) | 11.17 | 0.74 |
| Confirmation/write latency per attestation, p95 (ms) | 14.31 | 0.95 |
| Time-to-verdict, median (ms) | 31.21 | 4.43 |
| Time-to-verdict, p95 (ms) | 39.69 | 4.84 |
| Sequential throughput (samples/s) | 11.07 | 125.70 |
| Verdict query latency, median (ms) | 5.859 | 0.679 |
| Verdict query latency, p95 (ms) | 6.760 | 0.759 |
| On-chain EVM storage per sample (bytes) | 416 | 0 (no chain) |
| Off-chain evidence per sample, mean (bytes) | 1,060.4 | 1,060.4 |
| Registry DB size per sample (bytes) | fixed contract storage | 1,146.9 |

## Gas by position and finalisation

| Attestation position | n | Mean gas | Median gas |
|---|---:|---:|---:|
| first | 50 | 142,663.68 | 142,656.00 |
| second | 50 | 128,452.08 | 128,507.50 |
| third | 50 | 125,307.30 | 125,235.00 |

- Finalising transaction mean gas: 128,510.96 (n=50)
- Non-finalising transaction mean gas: 133,956.05 (n=100)

## Notes

- ML inference and evidence preparation were completed before timing and are excluded from ledger metrics.
- Throughput is the full sequential pass (three attestations, mirror updates, final read) divided by N.
- On-chain storage counts packed EVM storage slots only (4 per attestation + 1 per verdict); logs, receipts and calldata are excluded.
- Hypothetical public-chain cost at 20 gwei and $3,000/ETH: $23.7854 per sample, $23,785.38 per 1,000 samples. Illustrative only.
- This is a single-node local Hardhat testbed. It is not a public-network latency, fee, decentralisation or reorg-resistance measurement.
- Verifier sanity check: 50/50 samples verified after benchmark.
