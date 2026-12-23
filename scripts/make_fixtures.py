"""Select deterministic demo, benchmark and security fixtures from test predictions.

All fixtures are held-out BODMAS test rows. Selection uses the frozen test
predictions from evaluate_ml.py so the live demo is reproducible.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import config, data  # noqa: E402

BENCHMARK_N = 50
BENCHMARK_BENIGN = 25
BENCHMARK_MALICIOUS = 25


def main() -> None:
    if not config.TEST_PREDICTIONS_PATH.exists():
        raise SystemExit("Run scripts/evaluate_ml.py before scripts/make_fixtures.py")
    pred = np.load(config.TEST_PREDICTIONS_PATH)
    test_idx = pred["test_idx"]
    y = pred["y_test"].astype(int)
    v = {
        "lightgbm": pred["lightgbm_verdict"].astype(int),
        "extratrees": pred["extratrees_verdict"].astype(int),
        "logreg": pred["logreg_verdict"].astype(int),
    }
    q = pred["quorum_verdict"].astype(int)
    mean_p = pred["mean_prob"].astype(float)
    probs = {
        "lightgbm": pred["lightgbm_prob"].astype(float),
        "extratrees": pred["extratrees_prob"].astype(float),
        "logreg": pred["logreg_prob"].astype(float),
    }
    n_pos = len(test_idx)

    all_agree = (v["lightgbm"] == v["extratrees"]) & (v["lightgbm"] == v["logreg"])
    unanimous_mal = np.where((y == 1) & (all_agree) & (v["lightgbm"] == 1))[0]
    unanimous_ben = np.where((y == 0) & (all_agree) & (v["lightgbm"] == 0))[0]
    nonunanimous_correct = np.where((q == y) & (~all_agree))[0]
    quorum_errors = np.where(q != y)[0]
    first_two_split = np.where(v["lightgbm"] != v["extratrees"])[0]

    used: set[int] = set()

    def pick(candidates: np.ndarray, *, exclude_used: bool = True, key=None) -> int:
        pool = [int(p) for p in candidates if (not exclude_used or int(p) not in used)]
        if not pool:
            raise SystemExit("No candidate fixture satisfies the selection criteria.")
        if key is not None:
            pool = sorted(pool, key=key, reverse=True)
        chosen = pool[0]
        used.add(chosen)
        return chosen

    def third_dissent(pos: int) -> int:
        """Return index 0..2 of the lone dissenting detector, or -1."""
        votes = [v[d][pos] for d in ("lightgbm", "extratrees", "logreg")]
        if votes.count(1) == 2 and votes.count(0) == 1:
            for i, d in enumerate(("lightgbm", "extratrees", "logreg")):
                if v[d][pos] == 0:
                    return i
        if votes.count(0) == 2 and votes.count(1) == 1:
            for i, d in enumerate(("lightgbm", "extratrees", "logreg")):
                if v[d][pos] == 1:
                    return i
        return -1

    def entry(pos: int, reason: str) -> dict[str, Any]:
        info = data.sample_row_info(int(test_idx[pos]))
        info.update(
            {
                "local_test_position": int(pos),
                "reason": reason,
                "expected_detections": {
                    d: {
                        "verdict": int(v[d][pos]),
                        "probability": float(probs[d][pos]),
                    }
                    for d in ("lightgbm", "extratrees", "logreg")
                },
                "expected_quorum": {
                    "verdict": int(q[pos]),
                    "malicious_votes": int(v["lightgbm"][pos] + v["extratrees"][pos] + v["logreg"][pos]),
                    "dissenting_detector_index": third_dissent(int(pos)),
                },
                "mean_probability": float(mean_p[pos]),
                "correct": bool(q[pos] == y[pos]),
            }
        )
        return info

    def valid_sha(pos: int) -> bool:
        return data.sample_row_info(int(test_idx[pos])).get("id_kind") == "sha256"

    # 1) Hero malicious: unanimous malicious, prefer a named family and stable SHA id.
    hero_mal_pos = pick(
        unanimous_mal,
        key=lambda p: (
            valid_sha(p),
            data.sample_row_info(int(test_idx[p])).get("family") is not None,
            float(mean_p[p]),
        ),
    )
    hero_mal_family = data.sample_row_info(int(test_idx[hero_mal_pos])).get("family")

    # 2) Hero benign: unanimous benign, prefer a stable SHA id and low P(malicious).
    hero_ben_pos = pick(unanimous_ben, key=lambda p: (valid_sha(p), -float(mean_p[p])))

    # 3) A 2-1 split where quorum is still correct (shows quorum + audit dissent).
    split_pos = pick(
        nonunanimous_correct,
        key=lambda p: (third_dissent(p) >= 0, -(abs(float(mean_p[p]) - 0.5))),
    )

    # 4) A second unanimous malicious sample from a different family (if possible).
    alt_mal_candidates = np.array(
        [
            p
            for p in unanimous_mal
            if int(p) not in used
            and data.sample_row_info(int(test_idx[int(p)])).get("family") != hero_mal_family
        ],
        dtype=int,
    )
    if len(alt_mal_candidates) > 0:
        alt_mal_pos = pick(alt_mal_candidates, key=lambda p: (valid_sha(p), float(mean_p[p])))
    else:
        alt_mal_pos = pick(unanimous_mal, key=lambda p: (valid_sha(p), float(mean_p[p])))

    # 5) A quorum error if one exists (honest error to discuss limitations).
    error_entries: list[dict[str, Any]] = []
    if len(quorum_errors) > 0:
        # Prefer a false positive or false negative where all three models were wrong.
        err_pos = pick(
            quorum_errors,
            key=lambda p: (
                bool(all_agree[p]),
                -float(abs(mean_p[p] - 0.5)),
            ),
        )
        error_entries.append(entry(err_pos, "quorum_error_example"))
    else:
        err_pos = None

    demo_entries = [
        entry(hero_mal_pos, "hero_malicious_unanimous"),
        entry(hero_ben_pos, "hero_benign_unanimous"),
        entry(split_pos, "two_of_three_split_correct"),
        entry(alt_mal_pos, "second_malicious_different_family"),
    ]
    demo_entries.extend(error_entries)

    # Security fixtures (disjoint from demo and benchmark).
    rogue_pos = pick(
        unanimous_ben,
        key=lambda p: (valid_sha(p), -float(mean_p[p])),
    )
    # Split first two detectors for the 1-1 "third detector offline" scenario.
    split_first_two_pool = [p for p in first_two_split if p not in used]
    if not split_first_two_pool:
        # Fallback: any unused sample; the harness may still submit the two
        # stored honest verdicts and show a 1-1 split if they differ.
        split_first_two_pool = [p for p in range(n_pos) if p not in used]
    split_offline_pos = pick(np.array(split_first_two_pool, dtype=int))
    security = {
        "rogue_honest_benign": entry(rogue_pos, "two_honest_benign_vs_one_lying_detector"),
        "split_third_offline": entry(split_offline_pos, "first_two_detectors_disagree_third_offline"),
    }

    # Benchmark: deterministic, disjoint, stratified 25 benign + 25 malicious.
    remaining_ben = [int(p) for p in np.where(y == 0)[0] if int(p) not in used]
    remaining_mal = [int(p) for p in np.where(y == 1)[0] if int(p) not in used]
    rng = np.random.default_rng(20261219)
    chosen_ben = sorted(rng.choice(remaining_ben, size=BENCHMARK_BENIGN, replace=False).tolist())
    chosen_mal = sorted(rng.choice(remaining_mal, size=BENCHMARK_MALICIOUS, replace=False).tolist())
    chosen = chosen_ben + chosen_mal
    chosen.sort()
    benchmark_samples = []
    for pos in chosen:
        used.add(int(pos))
        info = data.sample_row_info(int(test_idx[pos]))
        benchmark_samples.append(
            {
                "local_test_position": int(pos),
                "row_index": int(info["row_index"]),
                "sample_hash": info["sample_hash"],
                "true_label": int(info["true_label"]),
                "family": info["family"],
            }
        )

    fixtures = {
        "dataset": "BODMAS",
        "split": "held-out test (20%, seed 42)",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "demo": demo_entries,
        "benchmark": {
            "n": len(benchmark_samples),
            "benign": BENCHMARK_BENIGN,
            "malicious": BENCHMARK_MALICIOUS,
            "selection": "numpy default_rng(20261219), stratified 25 benign + 25 malicious, disjoint from demo/security",
            "samples": benchmark_samples,
        },
        "security": security,
        "all_disjoint": len(used) == len(demo_entries) + 2 + len(benchmark_samples),
    }
    config.DATA_FIXTURES.mkdir(parents=True, exist_ok=True)
    config.DEMO_FIXTURES_PATH.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

    print(f"Wrote {config.DEMO_FIXTURES_PATH}")
    for fx in demo_entries:
        print(
            f"  demo {fx['reason']}: row={fx['row_index']} label={fx['true_label_name']} "
            f"family={fx['family']} votes={fx['expected_quorum']['malicious_votes']}/3 "
            f"quorum={fx['expected_quorum']['verdict']} correct={fx['correct']}"
        )
    print(
        f"  benchmark: {len(benchmark_samples)} samples "
        f"({BENCHMARK_BENIGN} benign, {BENCHMARK_MALICIOUS} malicious)"
    )
    for name, fx in security.items():
        print(f"  security {name}: row={fx['row_index']} label={fx['true_label_name']} family={fx['family']}")


if __name__ == "__main__":
    main()
