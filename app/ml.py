"""Detector training, offline evaluation helpers and live inference."""
from __future__ import annotations

import json
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from . import config

MAX_FPR_FOR_THRESHOLD = 0.01
LOGREG_TOP_FEATURES = 300


# ---------------------------------------------------------------------------
# Threshold selection and metrics (pure functions; used by training + tests)
# ---------------------------------------------------------------------------
def binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    """Compute classification metrics from hard 0/1 predictions."""
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = f1_score(y_true, y_pred, zero_division=0)
    return {
        "n": int(len(y_true)),
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "specificity": float(specificity),
        "f1": float(f1),
        "fpr": float(fpr),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def detection_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray
) -> dict[str, Any]:
    """Hard-label metrics plus threshold-free ROC-AUC and PR-AUC."""
    out = binary_metrics(y_true, y_pred)
    y_true = np.asarray(y_true, dtype=int)
    y_score = np.asarray(y_score, dtype=float)
    out["roc_auc"] = float(roc_auc_score(y_true, y_score))
    out["pr_auc"] = float(average_precision_score(y_true, y_score))
    return out


def tune_threshold(
    y_true: np.ndarray,
    probs: np.ndarray,
    *,
    max_fpr: float = MAX_FPR_FOR_THRESHOLD,
) -> dict[str, Any]:
    """Choose a probability threshold on validation data only.

    Rule: maximise F1 subject to FPR <= max_fpr. If no threshold satisfies the
    FPR constraint, fall back to the unconstrained F1-maximising threshold and
    record that the constraint could not be met.
    """
    y_true = np.asarray(y_true, dtype=int)
    probs = np.asarray(probs, dtype=float)
    candidates = np.unique(
        np.concatenate([np.linspace(0.0, 1.0, 1001), np.quantile(probs, np.linspace(0, 1, 501))])
    )
    # Always include a threshold above any observed probability (predict all benign).
    candidates = np.unique(np.concatenate([candidates, [float(probs.max()) + 1e-6]]))

    best_constrained: dict[str, Any] | None = None
    best_any: dict[str, Any] | None = None
    for threshold in candidates:
        threshold = float(threshold)
        pred = (probs >= threshold).astype(int)
        m = binary_metrics(y_true, pred)
        entry = {
            "threshold": threshold,
            "f1": m["f1"],
            "fpr": m["fpr"],
            "precision": m["precision"],
            "recall": m["recall"],
        }
        key = (m["f1"], m["precision"], m["recall"])
        if best_any is None or key > (best_any["f1"], best_any["precision"], best_any["recall"]):
            best_any = entry
        if m["fpr"] <= max_fpr:
            if best_constrained is None or key > (
                best_constrained["f1"],
                best_constrained["precision"],
                best_constrained["recall"],
            ):
                best_constrained = entry

    if best_constrained is not None:
        selected = dict(best_constrained)
        selected["constraint_met"] = True
        selected["max_fpr"] = max_fpr
        selected["fallback_reason"] = None
    else:
        assert best_any is not None
        selected = dict(best_any)
        selected["constraint_met"] = False
        selected["max_fpr"] = max_fpr
        selected["fallback_reason"] = (
            f"No validation threshold met FPR <= {max_fpr:.2%}; used unconstrained max-F1 threshold."
        )
    return selected


def verdicts_from_probs(probs: np.ndarray, threshold: float) -> np.ndarray:
    return (np.asarray(probs, dtype=float) >= float(threshold)).astype(int)


def confidence_bps(probs: np.ndarray) -> np.ndarray:
    """Confidence in the predicted class in basis points (0..10000)."""
    p = np.asarray(probs, dtype=float)
    conf = np.maximum(p, 1.0 - p)
    return np.clip(np.rint(conf * 10000.0), 0, 10000).astype(int)


def prob_to_bps(probs: np.ndarray) -> np.ndarray:
    return np.clip(np.rint(np.asarray(probs, dtype=float) * 10000.0), 0, 10000).astype(int)


# ---------------------------------------------------------------------------
# Model loading and inference
# ---------------------------------------------------------------------------
@lru_cache(maxsize=1)
def load_model_bundle() -> dict[str, Any]:
    """Load the three trained model artifacts and frozen metadata."""
    if not config.MODEL_META_PATH.exists():
        raise FileNotFoundError(
            f"Missing {config.MODEL_META_PATH}. Run: python scripts/train_models.py"
        )
    meta = json.loads(config.MODEL_META_PATH.read_text(encoding="utf-8"))
    bundle: dict[str, Any] = {"meta": meta, "models": {}}
    for det in config.DETECTORS:
        artifact = config.MODELS_DIR / det["artifact"]
        if not artifact.exists():
            raise FileNotFoundError(f"Missing model artifact {artifact}")
        bundle["models"][det["detector_id"]] = joblib.load(artifact)
    return bundle


def predict_proba_from_model(detector_id: str, model: Any, X: np.ndarray) -> np.ndarray:
    """Return P(malicious) for a loaded/fitted model artifact."""
    X = np.asarray(X, dtype=np.float32)
    if X.ndim == 1:
        X = X.reshape(1, -1)
    if detector_id == "logreg":
        selector = np.asarray(model["feature_indices"], dtype=int)
        scaled = model["scaler"].transform(X[:, selector])
        prob = model["model"].predict_proba(scaled)[:, 1]
    else:
        prob = model.predict_proba(X)[:, 1]
    return np.asarray(prob, dtype=float)


def predict_proba(detector_id: str, X: np.ndarray) -> np.ndarray:
    """Return P(malicious) for each row, using float32 input features."""
    bundle = load_model_bundle()
    return predict_proba_from_model(detector_id, bundle["models"][detector_id], X)


def detector_threshold(detector_id: str) -> float:
    meta = load_model_bundle()["meta"]
    return float(meta["detectors"][detector_id]["threshold"])


def detect_batch(X_rows: np.ndarray) -> dict[str, dict[str, np.ndarray]]:
    """Run all detectors on a batch of feature rows.

    Returns per-detector probabilities, verdicts, confidence bps and
    p_malicious bps.
    """
    X_rows = np.asarray(X_rows, dtype=np.float32)
    if X_rows.ndim == 1:
        X_rows = X_rows.reshape(1, -1)
    out: dict[str, dict[str, np.ndarray]] = {}
    for det in config.DETECTORS:
        did = det["detector_id"]
        probs = predict_proba(did, X_rows)
        threshold = detector_threshold(did)
        verdicts = verdicts_from_probs(probs, threshold)
        out[did] = {
            "prob": probs,
            "p_malicious_bps": prob_to_bps(probs),
            "threshold_bps": int(round(threshold * 10000)),
            "verdict": verdicts,
            "confidence_bps": confidence_bps(probs),
        }
    return out


def detect_one(X_row: np.ndarray) -> list[dict[str, Any]]:
    """Run all detectors on one feature vector and return UI-friendly results."""
    batch = detect_batch(np.asarray(X_row, dtype=np.float32).reshape(1, -1))
    rows: list[dict[str, Any]] = []
    for det in config.DETECTORS:
        did = det["detector_id"]
        r = batch[did]
        probability = float(r["prob"][0])
        threshold = float(r["threshold_bps"]) / 10000.0
        rows.append(
            {
                "detector_id": did,
                "display_name": det["display_name"],
                "model_id": det["model_id"],
                "account_index": det["account_index"],
                "probability": probability,
                "p_malicious_bps": int(r["p_malicious_bps"][0]),
                "threshold": threshold,
                "threshold_bps": int(r["threshold_bps"]),
                "verdict": int(r["verdict"][0]),
                "verdict_label": "malicious" if int(r["verdict"][0]) == 1 else "benign",
                "confidence_bps": int(r["confidence_bps"][0]),
            }
        )
    return rows


def summarize_quorum(detections: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarise a 2-of-3 quorum from detector result rows (all three votes)."""
    votes = [int(d["verdict"]) for d in detections]
    malicious = sum(votes)
    benign = len(votes) - malicious
    finalized = malicious >= config.QUORUM or benign >= config.QUORUM
    verdict = 1 if malicious >= config.QUORUM else 0 if benign >= config.QUORUM else None
    return {
        "finalized": bool(finalized),
        "verdict": int(verdict) if verdict is not None else None,
        "verdict_label": (
            "malicious" if verdict == 1 else "benign" if verdict == 0 else "unfinalized (split)"
        ),
        "malicious_votes": int(malicious),
        "benign_votes": int(benign),
        "quorum": int(config.QUORUM),
    }


def utc_iso(ts: int | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))
