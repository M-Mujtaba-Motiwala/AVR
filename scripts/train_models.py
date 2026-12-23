"""Train the three static-feature detectors and freeze validation thresholds.

Outputs (all gitignored artifacts except metadata summaries):
  models/lightgbm-v1.joblib, models/extratrees-v1.joblib, models/logreg-v1.joblib
  models/model_meta.json
  data/processed/val_predictions.npz  (for reproducibility checks)
  experiments/results/training_summary.json

The held-out test split is NOT used here; thresholds are tuned on validation
only and then frozen.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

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
    train_idx, val_idx = splits["train"], splits["val"]
    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    log(f"Loaded BODMAS X={X.shape} train={len(train_idx)} val={len(val_idx)}")

    val_predictions: dict[str, np.ndarray] = {}
    detectors_meta: dict[str, dict] = {}
    timings: dict[str, float] = {}

    # --- D1: LightGBM -----------------------------------------------------
    log("Training lightgbm-v1 ...")
    t0 = time.perf_counter()
    lgbm = lgb.LGBMClassifier(
        n_estimators=1000,
        learning_rate=0.05,
        num_leaves=63,
        max_depth=-1,
        min_child_samples=20,
        subsample=1.0,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        random_state=config.RANDOM_SEED,
        n_jobs=-1,
        verbosity=-1,
    )
    lgbm.fit(
        X_train,
        y_train,
        eval_set=[(X_val, y_val)],
        eval_metric="binary_logloss",
        callbacks=[lgb.early_stopping(50, verbose=False), lgb.log_evaluation(100)],
    )
    timings["lightgbm_train_seconds"] = time.perf_counter() - t0
    lightgbm_path = config.MODELS_DIR / "lightgbm-v1.joblib"
    joblib.dump(lgbm, lightgbm_path, compress=3)
    log(f"Saved {lightgbm_path.name} in {timings['lightgbm_train_seconds']:.1f}s (best_iter={lgbm.best_iteration_})")

    p_val_lgb = ml.predict_proba_from_model("lightgbm", lgbm, X_val)
    th_lgb = ml.tune_threshold(y_val, p_val_lgb)
    val_predictions["lightgbm"] = p_val_lgb

    # Feature importance on train (gain) for the linear detector selector.
    importance = np.asarray(lgbm.booster_.feature_importance(importance_type="gain"))
    top_features = np.argsort(importance)[::-1][: ml.LOGREG_TOP_FEATURES].astype(int)
    log(f"Selected top {len(top_features)} LightGBM-gain features for logreg")

    # --- D2: ExtraTrees ---------------------------------------------------
    log("Training extratrees-v1 ...")
    t0 = time.perf_counter()
    extratrees = ExtraTreesClassifier(
        n_estimators=150,
        max_features="sqrt",
        max_depth=26,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=config.RANDOM_SEED,
    )
    extratrees.fit(X_train, y_train)
    timings["extratrees_train_seconds"] = time.perf_counter() - t0
    extratrees_path = config.MODELS_DIR / "extratrees-v1.joblib"
    joblib.dump(extratrees, extratrees_path, compress=3)
    log(f"Saved {extratrees_path.name} in {timings['extratrees_train_seconds']:.1f}s")

    p_val_et = ml.predict_proba_from_model("extratrees", extratrees, X_val)
    th_et = ml.tune_threshold(y_val, p_val_et)
    val_predictions["extratrees"] = p_val_et

    # --- D3: Logistic regression on top-300 features ----------------------
    log("Training logreg-v1 ...")
    t0 = time.perf_counter()
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train[:, top_features]).astype(np.float32)
    logreg = LogisticRegression(
        C=1.0,
        max_iter=300,
        solver="lbfgs",
        random_state=config.RANDOM_SEED,
    )
    logreg.fit(X_train_scaled, y_train)
    timings["logreg_train_seconds"] = time.perf_counter() - t0
    logreg_bundle = {
        "model": logreg,
        "scaler": scaler,
        "feature_indices": top_features.tolist(),
    }
    logreg_path = config.MODELS_DIR / "logreg-v1.joblib"
    joblib.dump(logreg_bundle, logreg_path, compress=3)
    log(f"Saved {logreg_path.name} in {timings['logreg_train_seconds']:.1f}s")

    p_val_lr = ml.predict_proba_from_model("logreg", logreg_bundle, X_val)
    th_lr = ml.tune_threshold(y_val, p_val_lr)
    val_predictions["logreg"] = p_val_lr

    thresholds = {"lightgbm": th_lgb, "extratrees": th_et, "logreg": th_lr}
    for det in config.DETECTORS:
        did = det["detector_id"]
        th = thresholds[did]
        val_pred = ml.verdicts_from_probs(val_predictions[did], th["threshold"])
        val_metrics = ml.binary_metrics(y_val, val_pred)
        detectors_meta[did] = {
            "detector_id": did,
            "display_name": det["display_name"],
            "model_id": det["model_id"],
            "account_index": det["account_index"],
            "artifact": det["artifact"],
            "threshold": float(th["threshold"]),
            "threshold_bps": int(round(th["threshold"] * 10000)),
            "threshold_selection": th,
            "val_metrics_at_frozen_threshold": val_metrics,
            "train_seconds": timings.get(f"{did}_train_seconds"),
        }
        log(
            f"{det['model_id']}: threshold={th['threshold']:.6f} "
            f"F1={val_metrics['f1']:.4f} FPR={val_metrics['fpr']:.4f} "
            f"constraint_met={th['constraint_met']}"
        )

    # Quorum on validation (for reference only; test metrics computed separately).
    quorum_val = (
        ml.verdicts_from_probs(val_predictions["lightgbm"], th_lgb["threshold"])
        + ml.verdicts_from_probs(val_predictions["extratrees"], th_et["threshold"])
        + ml.verdicts_from_probs(val_predictions["logreg"], th_lr["threshold"])
        >= config.QUORUM
    ).astype(int)

    meta = {
        "dataset": "BODMAS",
        "seed": config.RANDOM_SEED,
        "split": {"train": len(train_idx), "val": len(val_idx)},
        "threshold_rule": "maximise validation F1 subject to FPR <= 0.01; fallback max F1",
        "logreg_feature_count": int(len(top_features)),
        "detectors": detectors_meta,
        "val_quorum_metrics": ml.detection_metrics(
            y_val,
            quorum_val,
            (p_val_lgb + p_val_et + p_val_lr) / 3.0,
        ),
        "timings": timings,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    config.MODEL_META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    np.savez_compressed(
        config.DATA_PROCESSED / "val_predictions.npz",
        lightgbm=p_val_lgb,
        extratrees=p_val_et,
        logreg=p_val_lr,
        quorum=quorum_val.astype(np.int8),
    )
    (config.RESULTS_DIR / "training_summary.json").write_text(
        json.dumps(
            {
                "thresholds": thresholds,
                "timings": timings,
                "lightgbm_best_iteration": int(lgbm.best_iteration_ or 0),
                "logreg_feature_count": int(len(top_features)),
                "trained_at": meta["trained_at"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    log("Training complete. Thresholds frozen.")


if __name__ == "__main__":
    main()
