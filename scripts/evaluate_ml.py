"""One-shot held-out BODMAS evaluation of the three detectors and 2-of-3 quorum.

Reads frozen thresholds from models/model_meta.json, computes predictions on
the test split, and writes:
  experiments/results/ml_metrics.json
  experiments/results/ml_metrics.csv
  data/processed/test_predictions.npz
  experiments/results/evaluation_summary.json
"""
from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import config, data, ml  # noqa: E402


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def main() -> None:
    config.ensure_dirs()
    X, y = data.load_bodmas()
    splits = data.load_splits()
    test_idx = splits["test"]
    y_test = y[test_idx]
    X_test = X[test_idx]
    meta = ml.load_model_bundle()["meta"]
    log(f"Evaluating {len(test_idx)} held-out test samples...")

    t0 = time.perf_counter()
    batch = ml.detect_batch(X_test)
    log(f"Inference on test set took {time.perf_counter() - t0:.1f}s")

    models_out: dict[str, dict] = {}
    csv_rows: list[dict] = []
    probs_by_det: dict[str, np.ndarray] = {}
    verdicts_by_det: dict[str, np.ndarray] = {}

    for det in config.DETECTORS:
        did = det["detector_id"]
        probs = batch[did]["prob"]
        verdicts = batch[did]["verdict"]
        probs_by_det[did] = probs
        verdicts_by_det[did] = verdicts
        metrics = ml.detection_metrics(y_test, verdicts, probs)
        info = meta["detectors"][did]
        models_out[did] = {
            "detector_id": did,
            "display_name": det["display_name"],
            "model_id": det["model_id"],
            "threshold": info["threshold"],
            "threshold_bps": info["threshold_bps"],
            "threshold_selection": info["threshold_selection"],
            "val_f1": info["val_metrics_at_frozen_threshold"]["f1"],
            "metrics": metrics,
        }
        csv_rows.append({"name": det["model_id"], "kind": "single_detector", **metrics})
        log(
            f"{det['model_id']}: acc={metrics['accuracy']:.4f} prec={metrics['precision']:.4f} "
            f"rec={metrics['recall']:.4f} f1={metrics['f1']:.4f} fpr={metrics['fpr']:.4f}"
        )

    malicious_votes = sum(verdicts_by_det[d["detector_id"]] for d in config.DETECTORS)
    quorum_verdicts = (malicious_votes >= config.QUORUM).astype(int)
    mean_prob = np.mean([probs_by_det[d["detector_id"]] for d in config.DETECTORS], axis=0)
    quorum_metrics = ml.detection_metrics(y_test, quorum_verdicts, mean_prob)
    quorum_out = {
        "rule": "malicious if >= 2 of 3 detector verdicts are malicious",
        "quorum": config.QUORUM,
        "ranking_score": "mean of the three P(malicious) scores",
        "metrics": quorum_metrics,
    }
    csv_rows.append({"name": "quorum-2-of-3", "kind": "quorum", **quorum_metrics})
    log(
        f"quorum-2-of-3: acc={quorum_metrics['accuracy']:.4f} f1={quorum_metrics['f1']:.4f} "
        f"fpr={quorum_metrics['fpr']:.4f}"
    )

    # Single best detector chosen by validation F1 (not test F1).
    best_did = max(
        models_out,
        key=lambda did: (models_out[did]["val_f1"], -models_out[did]["threshold"]),
    )
    best_single = {
        "selection_rule": "highest validation F1 at frozen threshold",
        "detector_id": best_did,
        "model_id": models_out[best_did]["model_id"],
        "test_metrics": models_out[best_did]["metrics"],
    }

    # Counts of detector disagreement on test (for discussion / error analysis).
    all_agree = int(
        (
            (verdicts_by_det["lightgbm"] == verdicts_by_det["extratrees"])
            & (verdicts_by_det["lightgbm"] == verdicts_by_det["logreg"])
        ).sum()
    )
    quorum_errors = int((quorum_verdicts != y_test).sum())
    disagreement = {
        "unanimous": all_agree,
        "not_unanimous": int(len(y_test) - all_agree),
        "unanimous_pct": float(all_agree / len(y_test)),
        "quorum_errors": quorum_errors,
        "quorum_false_positives": int(quorum_metrics["fp"]),
        "quorum_false_negatives": int(quorum_metrics["fn"]),
    }

    out = {
        "dataset": "BODMAS",
        "split": "held-out test (20%, seed 42, stratified)",
        "n_test": int(len(y_test)),
        "n_test_benign": int((y_test == 0).sum()),
        "n_test_malicious": int((y_test == 1).sum()),
        "threshold_rule": meta["threshold_rule"],
        "models": models_out,
        "quorum": quorum_out,
        "best_single_detector_by_val_f1": best_single,
        "disagreement": disagreement,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    config.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (config.RESULTS_DIR / "ml_metrics.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    fieldnames = [
        "name",
        "kind",
        "n",
        "accuracy",
        "precision",
        "recall",
        "specificity",
        "f1",
        "fpr",
        "roc_auc",
        "pr_auc",
        "tn",
        "fp",
        "fn",
        "tp",
    ]
    with (config.RESULTS_DIR / "ml_metrics.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in csv_rows:
            writer.writerow({k: row[k] for k in fieldnames})

    np.savez_compressed(
        config.TEST_PREDICTIONS_PATH,
        test_idx=test_idx.astype(np.int64),
        y_test=y_test.astype(np.int32),
        lightgbm_prob=probs_by_det["lightgbm"],
        extratrees_prob=probs_by_det["extratrees"],
        logreg_prob=probs_by_det["logreg"],
        lightgbm_verdict=verdicts_by_det["lightgbm"].astype(np.int8),
        extratrees_verdict=verdicts_by_det["extratrees"].astype(np.int8),
        logreg_verdict=verdicts_by_det["logreg"].astype(np.int8),
        quorum_verdict=quorum_verdicts.astype(np.int8),
        mean_prob=mean_prob,
    )
    (config.RESULTS_DIR / "evaluation_summary.json").write_text(
        json.dumps(
            {
                "n_test": int(len(y_test)),
                "evaluated_at": out["generated_at"],
                "test_touched_once": True,
                "best_single_by_val_f1": best_did,
                "quorum_f1": quorum_metrics["f1"],
                "disagreement": disagreement,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    log("Evaluation files written.")


if __name__ == "__main__":
    main()
