"""Detection metric, threshold-selection and quorum-rule unit tests."""
from __future__ import annotations

import numpy as np
import pytest

from app import config, ml


def test_binary_metrics_confusion_counts_and_rates():
    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_pred = np.array([0, 0, 1, 0, 1, 1])
    m = ml.binary_metrics(y_true, y_pred)
    assert (m["tn"], m["fp"], m["fn"], m["tp"]) == (2, 1, 1, 2)
    assert m["n"] == 6
    assert m["accuracy"] == pytest.approx(4 / 6)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["specificity"] == pytest.approx(2 / 3)
    assert m["fpr"] == pytest.approx(1 / 3)
    assert m["f1"] == pytest.approx(2 / 3)


def test_binary_metrics_handles_no_positive_predictions():
    m = ml.binary_metrics(np.array([0, 1]), np.array([0, 0]))
    assert m["precision"] == 0.0
    assert m["f1"] == 0.0
    assert m["fpr"] == 0.0


def test_tune_threshold_selects_f1_optimal_subject_to_fpr_cap():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    probs = np.array([0.05, 0.10, 0.20, 0.35, 0.40, 0.70, 0.85, 0.95])
    selected = ml.tune_threshold(y, probs, max_fpr=0.01)
    assert selected["constraint_met"] is True
    assert selected["fpr"] <= 0.01
    assert selected["f1"] == pytest.approx(1.0)
    assert selected["recall"] == pytest.approx(1.0)
    # Any threshold in (0.35, 0.40] separates the classes perfectly.
    assert 0.35 < selected["threshold"] <= 0.40


def test_tune_threshold_respects_tighter_fpr_cap_at_cost_of_recall():
    y = np.array([0, 0, 0, 1, 1, 1])
    # Benign samples score 0.05, 0.20, 0.80; malicious samples score 0.45, 0.70, 0.90.
    probs = np.array([0.05, 0.20, 0.80, 0.45, 0.70, 0.90])
    loose = ml.tune_threshold(y, probs, max_fpr=0.5)
    assert loose["constraint_met"] is True
    assert loose["fpr"] <= 0.5
    assert loose["recall"] == pytest.approx(1.0)
    # A threshold of 0.4 accepts the 0.80 benign sample: TP=3, FP=1, FN=0, TN=2.
    assert loose["f1"] == pytest.approx(6 / 7)

    strict = ml.tune_threshold(y, probs, max_fpr=0.0)
    # With an FPR cap of zero, the threshold must exceed 0.80, losing two of the
    # three malicious samples: TP=1, FP=0, FN=2, TN=3.
    assert strict["constraint_met"] is True
    assert strict["fpr"] == 0.0
    assert strict["recall"] == pytest.approx(1 / 3)
    assert strict["f1"] == pytest.approx(0.5)
    assert strict["threshold"] > 0.80


def test_tune_threshold_all_benign_threshold_is_available_under_fpr_constraint():
    y = np.array([0, 0, 1, 1])
    probs = np.array([0.9, 0.8, 0.7, 0.6])  # inverted / adversarial scores
    selected = ml.tune_threshold(y, probs, max_fpr=0.01)
    assert selected["constraint_met"] is True
    assert selected["fpr"] == 0.0
    assert selected["f1"] == 0.0
    assert selected["threshold"] > 0.9


def test_tune_threshold_falls_back_to_unconstrained_max_f1_when_infeasible():
    y = np.array([0, 0, 1, 1])
    probs = np.array([0.1, 0.2, 0.8, 0.9])
    selected = ml.tune_threshold(y, probs, max_fpr=-1.0)  # impossible cap triggers fallback
    assert selected["constraint_met"] is False
    assert "No validation threshold met FPR" in selected["fallback_reason"]
    assert selected["f1"] == pytest.approx(1.0)


def test_frozen_thresholds_against_validation_metrics():
    meta_path = config.MODEL_META_PATH
    if not meta_path.exists():
        pytest.skip("Models not trained (models/model_meta.json missing)")
    import json

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    expected = {"lightgbm": 0.43, "extratrees": 0.506, "logreg": 0.825}
    for det in config.DETECTORS:
        did = det["detector_id"]
        entry = meta["detectors"][did]
        selection = entry["threshold_selection"]
        assert entry["threshold"] == pytest.approx(expected[did], abs=1e-9)
        assert entry["threshold_bps"] == round(expected[did] * 10000)
        assert selection["max_fpr"] == pytest.approx(0.01)
        assert selection["constraint_met"] is True
        assert selection["fpr"] <= 0.01
        assert entry["val_metrics_at_frozen_threshold"]["fpr"] <= 0.01


def test_confidence_and_probability_basis_points_bounds():
    probs = np.array([-0.2, 0.0, 0.42, 0.5, 1.0, 1.3])
    bps = ml.prob_to_bps(probs)
    assert bps.tolist() == [0, 0, 4200, 5000, 10000, 10000]
    conf = ml.confidence_bps(probs)
    assert conf.tolist() == [10000, 10000, 5800, 5000, 10000, 10000]
    assert conf.dtype == np.int64 or conf.dtype == int


def test_verdicts_from_probs_uses_inclusive_threshold():
    probs = np.array([0.4299, 0.43, 0.4301])
    assert ml.verdicts_from_probs(probs, 0.43).tolist() == [0, 1, 1]


def test_summarize_quorum_all_majority_patterns():
    def dets(votes):
        return [{"verdict": v} for v in votes]

    m3 = ml.summarize_quorum(dets([1, 1, 1]))
    assert m3["finalized"] is True and m3["verdict"] == 1
    assert m3["malicious_votes"] == 3 and m3["benign_votes"] == 0

    b3 = ml.summarize_quorum(dets([0, 0, 0]))
    assert b3["finalized"] is True and b3["verdict"] == 0

    m21 = ml.summarize_quorum(dets([1, 1, 0]))
    assert m21["finalized"] is True and m21["verdict"] == 1
    assert m21["malicious_votes"] == 2 and m21["benign_votes"] == 1

    b21 = ml.summarize_quorum(dets([1, 0, 0]))
    assert b21["finalized"] is True and b21["verdict"] == 0
    assert b21["malicious_votes"] == 1 and b21["benign_votes"] == 2

    # With all three votes cast a 1-1 split cannot occur; two-vote split is unfinalised.
    split = ml.summarize_quorum(dets([1, 0]))
    assert split["finalized"] is False and split["verdict"] is None
    assert split["malicious_votes"] == 1 and split["benign_votes"] == 1


def test_live_detection_on_fixtures_matches_expected_fixture_labels(fixtures):
    if not config.MODEL_META_PATH.exists():
        pytest.skip("Models not trained")
    from app import service

    for fx in fixtures["demo"]:
        analysis = service.analyze_sample(int(fx["row_index"]))
        assert len(analysis["detections"]) == 3
        expected = fx["expected_quorum"]
        assert analysis["quorum"]["malicious_votes"] == int(expected["malicious_votes"])
        assert analysis["quorum"]["finalized"] is True
        assert analysis["quorum"]["verdict"] == int(expected["verdict"])
        expected_label = "malicious" if int(expected["verdict"]) == 1 else "benign"
        assert analysis["quorum"]["verdict_label"] == expected_label
        # Fixtures flagged correct agree with the ground truth; the deliberately
        # included quorum-error fixture does not (and must not be hidden).
        if fx["correct"]:
            assert expected_label == fx["true_label_name"]
        else:
            assert expected_label != fx["true_label_name"]
        for det in analysis["detections"]:
            exp_det = fx["expected_detections"][det["detector_id"]]
            assert det["verdict"] == int(exp_det["verdict"])
            assert det["probability"] == pytest.approx(float(exp_det["probability"]), abs=1e-6)


def test_quorum_error_fixture_is_honestly_recorded(fixtures):
    """The prototype includes a known correlated-error sample rather than hiding it."""
    if not config.MODEL_META_PATH.exists():
        pytest.skip("Models not trained")
    from app import service

    fx = next(f for f in fixtures["demo"] if f["reason"] == "quorum_error_example")
    assert fx["true_label"] == 1 and fx["correct"] is False
    analysis = service.analyze_sample(int(fx["row_index"]))
    assert analysis["quorum"]["malicious_votes"] == 0
    assert analysis["quorum"]["finalized"] is True
    assert analysis["quorum"]["verdict"] == 0
    assert analysis["sample"]["true_label"] == 1
