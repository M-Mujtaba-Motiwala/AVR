"""Generate report/slide figures from saved evaluation results (no re-training).

Reads:
  experiments/results/ml_metrics.json
  experiments/results/benchmark.json
  data/processed/test_predictions.npz (optional; for error-overlap analysis)

Writes:
  experiments/results/error_analysis.json
  experiments/figures/fig_*.png and fig_*.pdf
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import config  # noqa: E402

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 11.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
        "figure.dpi": 110,
        "savefig.dpi": 200,
        "savefig.bbox": "tight",
        "legend.frameon": False,
    }
)

MODEL_COLORS = {
    "lightgbm": "#2563eb",
    "extratrees": "#059669",
    "logreg": "#7c3aed",
    "quorum": "#b45309",
}
ONCHAIN = "#1f5f99"
CENTRAL = "#d97706"
MODEL_LABELS = {
    "lightgbm": "LightGBM",
    "extratrees": "ExtraTrees",
    "logreg": "Logistic Regression",
    "quorum": "2-of-3 Quorum",
}


def save(fig: plt.Figure, stem: str) -> None:
    config.FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(config.FIGURES_DIR / f"{stem}.png")
    fig.savefig(config.FIGURES_DIR / f"{stem}.pdf")
    plt.close(fig)
    print(f"Wrote {stem}.png/.pdf")


def short_num(v: float) -> str:
    return f"{v:.3f}" if abs(v) < 10 else f"{v:,.0f}"


# ---------------------------------------------------------------------------
# 1. Detection metrics
# ---------------------------------------------------------------------------
def fig_ml_metrics(ml: dict[str, Any]) -> None:
    order = ["lightgbm", "extratrees", "logreg", "quorum"]
    quality = ["accuracy", "precision", "recall", "specificity", "f1"]
    getm = lambda k: ml["models"][k]["metrics"] if k != "quorum" else ml["quorum"]["metrics"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.4, 4.6), gridspec_kw={"width_ratios": [3.0, 1.25]})
    x = np.arange(len(quality))
    width = 0.2
    for i, k in enumerate(order):
        vals = [getm(k)[m] for m in quality]
        bars = ax1.bar(x + (i - 1.5) * width, vals, width, label=MODEL_LABELS[k], color=MODEL_COLORS[k])
        for b, v in zip(bars, vals):
            ax1.text(b.get_x() + b.get_width() / 2, v + 0.0012, f"{v:.4f}", ha="center", va="bottom", fontsize=6.6, rotation=90)
    ax1.set_xticks(x)
    ax1.set_xticklabels([m.capitalize() if m != "f1" else "F1" for m in quality])
    ax1.set_ylim(0.935, 1.028)
    ax1.set_ylabel("Score (y-axis truncated to show differences)")
    ax1.set_title("Held-out BODMAS test metrics (n = 26,888)")
    ax1.legend(ncol=4, loc="lower center", bbox_to_anchor=(0.5, -0.27), fontsize=8.6)

    fprs = [getm(k)["fpr"] * 100 for k in order]
    bars = ax2.bar(np.arange(len(order)), fprs, color=[MODEL_COLORS[k] for k in order], width=0.62)
    for b, v in zip(bars, fprs):
        ax2.text(b.get_x() + b.get_width() / 2, v + 0.03, f"{v:.3f}%", ha="center", va="bottom", fontsize=8.4)
    ax2.axhline(1.0, color="#b91c1c", linestyle="--", linewidth=1.2)
    ax2.text(3.42, 1.03, "validation FPR cap 1%", color="#b91c1c", ha="right", va="bottom", fontsize=8)
    ax2.set_xticks(np.arange(len(order)))
    ax2.set_xticklabels([MODEL_LABELS[k] for k in order], rotation=22, ha="right", fontsize=8.4)
    ax2.set_ylim(0, 1.15)
    ax2.set_ylabel("False positive rate (%)")
    ax2.set_title("False positive rate (test)")
    fig.suptitle(
        "Detection accuracy: the quorum does not beat the best single detector (LightGBM)",
        fontsize=12.5,
        fontweight="bold",
        y=1.03,
    )
    save(fig, "fig_ml_metrics")


# ---------------------------------------------------------------------------
# 2. Confusion matrices
# ---------------------------------------------------------------------------
def fig_confusion_matrices(ml: dict[str, Any]) -> None:
    order = [["lightgbm", "extratrees"], ["logreg", "quorum"]]
    fig, axes = plt.subplots(2, 2, figsize=(10.4, 7.9))
    vmax = max(
        (ml["models"][k]["metrics"] if k != "quorum" else ml["quorum"]["metrics"])["tn"]
        for k in ["lightgbm", "extratrees", "logreg", "quorum"]
    )
    for row_axes, row_keys in zip(axes, order):
        for ax, k in zip(row_axes, row_keys):
            m = ml["models"][k]["metrics"] if k != "quorum" else ml["quorum"]["metrics"]
            mat = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
            ax.imshow(mat, cmap="Blues", vmin=0, vmax=vmax)
            ax.grid(False)
            for r in range(2):
                for c in range(2):
                    v = mat[r, c]
                    ax.text(c, r, f"{v:,}", ha="center", va="center", fontsize=16, fontweight="bold",
                            color="white" if v > vmax * 0.55 else "#111827")
            ax.set_xticks([0, 1], ["Pred benign", "Pred malicious"], fontsize=10)
            ax.set_yticks([0, 1], ["True benign", "True malicious"], fontsize=10)
            ax.set_title(f"{MODEL_LABELS[k]} — F1 {m['f1']:.4f} · FPR {m['fpr']*100:.2f}%", fontsize=12.0)
    fig.suptitle("Confusion matrices on the held-out test split (counts; n = 26,888)", fontsize=13.5, fontweight="bold", y=0.995)
    fig.tight_layout(rect=(0, 0, 1, 0.965), h_pad=2.2, w_pad=2.0)
    save(fig, "fig_confusion_matrices")


# ---------------------------------------------------------------------------
# 3. Systems benchmark: latency and throughput
# ---------------------------------------------------------------------------
def fig_system_latency_throughput(bench: dict[str, Any]) -> None:
    on, cen = bench["onchain"], bench["centralized"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.4, 4.5), gridspec_kw={"width_ratios": [1.7, 1.0]})

    groups = ["Attestation write\n(per attestation)", "Time-to-verdict\n(per sample)"]
    on_med = [on["confirmation_latency_seconds"]["overall"]["median"] * 1000, on["time_to_verdict_seconds"]["median"] * 1000]
    on_p95 = [on["confirmation_latency_seconds"]["overall"]["p95"] * 1000, on["time_to_verdict_seconds"]["p95"] * 1000]
    ce_med = [cen["attestation_write_latency_seconds"]["overall"]["median"] * 1000, cen["time_to_verdict_seconds"]["median"] * 1000]
    ce_p95 = [cen["attestation_write_latency_seconds"]["overall"]["p95"] * 1000, cen["time_to_verdict_seconds"]["p95"] * 1000]

    x = np.arange(len(groups))
    w = 0.19
    series = [
        ("AVR on-chain median", on_med, ONCHAIN, None),
        ("AVR on-chain p95", on_p95, ONCHAIN, "//"),
        ("Centralized median", ce_med, CENTRAL, None),
        ("Centralized p95", ce_p95, CENTRAL, "//"),
    ]
    for i, (label, vals, color, hatch) in enumerate(series):
        offset = (i - 1.5) * w
        bars = ax1.bar(x + offset, vals, w, label=label, color=color, alpha=1.0 if hatch is None else 0.62, hatch=hatch, edgecolor="white" if hatch is None else color)
        for b, v in zip(bars, vals):
            ax1.text(b.get_x() + b.get_width() / 2, v * 1.09, f"{v:.2f}", ha="center", va="bottom", fontsize=7.6, rotation=0)
    ax1.set_yscale("log")
    ax1.set_ylim(0.3, 120)
    ax1.set_xticks(x)
    ax1.set_xticklabels(groups)
    ax1.set_ylabel("Milliseconds (log scale)")
    ax1.set_title("Ledger latency (ML inference excluded)")
    ax1.legend(ncol=2, fontsize=8, loc="upper left")

    thr = [on["throughput_samples_per_second"], cen["throughput_samples_per_second"]]
    bars = ax2.bar([0, 1], thr, color=[ONCHAIN, CENTRAL], width=0.55)
    for b, v in zip(bars, thr):
        ax2.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.2f}", ha="center", va="bottom", fontsize=10, fontweight="bold")
    ax2.set_xticks([0, 1], ["AVR\non-chain", "Centralized\nSQLite"])
    ax2.set_ylim(0, max(thr) * 1.22)
    ax2.set_ylabel("Samples finalised per second")
    ax2.set_title("Sequential throughput")
    ratio = bench["comparison"]["central_vs_onchain_throughput_ratio"]
    ax2.text(0.5, max(thr) * 1.07, f"centralized is {ratio:.1f}× faster", ha="center", fontsize=8.6, color="#374151")
    fig.suptitle(
        f"Systems benchmark on local Hardhat (N = {bench['n_samples']}, automine, chain {bench['environment']['chain_id']})",
        fontsize=12.2,
        fontweight="bold",
        y=1.03,
    )
    save(fig, "fig_system_latency_throughput")


# ---------------------------------------------------------------------------
# 4. Gas by position
# ---------------------------------------------------------------------------
def fig_gas_by_position(bench: dict[str, Any]) -> None:
    on = bench["onchain"]
    pos = on["attestation_gas"]["by_position"]
    labels = [p["label"] for p in pos]
    means = [p["gas_used"]["mean"] for p in pos]
    medians = [p["gas_used"]["median"] for p in pos]
    fig, ax = plt.subplots(figsize=(8.6, 4.4))
    x = np.arange(len(pos))
    bars = ax.bar(x, means, width=0.56, color=["#1f5f99", "#0e7490", "#0f766e"])
    for i, (b, m, med) in enumerate(zip(bars, means, medians)):
        ax.text(b.get_x() + b.get_width() / 2, m + 900, f"mean {m:,.0f}\nmedian {med:,.0f}", ha="center", va="bottom", fontsize=8.4)
    ax.set_xticks(x, ["1st attestation\n(no finalisation)", "2nd attestation\n(finalises 2-of-3 majority)", "3rd attestation\n(post-finalisation audit)"])
    ax.set_ylim(110000, 164000)
    ax.set_ylabel("Gas used per attestation transaction")
    ax.set_title(
        f"Gas by attestation position (N = {bench['n_samples']} samples; mean {on['gas_per_sample']['mean']:,.0f} gas/sample)"
    )
    ax.text(
        0.5, 0.97,
        "Finalising transaction includes a cold SSTORE (0 → non-zero) for the verdict slot;\n"
        "post-finalisation attestation only updates existing tallies.",
        transform=ax.transAxes, ha="center", va="top", fontsize=8.4, color="#374151",
        bbox=dict(boxstyle="round,pad=0.4", facecolor="#f3f4f6", edgecolor="#d1d5db"),
    )
    save(fig, "fig_gas_by_position")


# ---------------------------------------------------------------------------
# 5. Storage
# ---------------------------------------------------------------------------
def fig_storage(bench: dict[str, Any]) -> None:
    on, cen = bench["onchain"], bench["centralized"]
    on_chain = on["storage"]["evm_storage_bytes_per_sample"]
    sqlite_bytes = cen["storage"]["sqlite_db_incremental_bytes_per_sample"]
    evidence = on["storage"]["offchain_evidence_bytes_per_sample"]["mean"]
    labels = ["EVM contract\nstorage", "SQLite registry\nincremental", "Off-chain evidence\n(canonical JSON files)"]
    vals = [on_chain, sqlite_bytes, evidence]
    colors = ["#1f5f99", CENTRAL, "#6b7280"]
    fig, ax = plt.subplots(figsize=(8.4, 4.2))
    bars = ax.bar(np.arange(3), vals, color=colors, width=0.55)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 22, f"{v:,.0f} B", ha="center", va="bottom", fontsize=9.6, fontweight="bold")
    ax.set_xticks(np.arange(3), labels)
    ax.set_ylim(0, max(vals) * 1.42)
    ax.set_ylabel("Bytes per sample")
    ax.set_title("Per-sample storage (on-chain slots vs mutable registry row vs shared evidence)")
    ax.text(
        0.5, 0.97,
        f"AVR total per sample ≈ {on_chain + evidence:,.0f} B on-chain + evidence\n"
        f"Centralized total per sample ≈ {sqlite_bytes + evidence:,.0f} B SQLite + evidence (no gas)",
        transform=ax.transAxes, ha="center", va="top", fontsize=8.8, color="#374151",
        bbox=dict(boxstyle="round,pad=0.45", facecolor="#f9fafb", edgecolor="#d1d5db"),
    )
    save(fig, "fig_storage")


# ---------------------------------------------------------------------------
# 6. Error analysis / correlated errors
# ---------------------------------------------------------------------------
def error_analysis(ml: dict[str, Any]) -> dict[str, Any] | None:
    pred_path = config.TEST_PREDICTIONS_PATH
    if not pred_path.exists():
        return None
    d = np.load(pred_path, allow_pickle=False)
    y = d["y_test"].astype(int)
    names = ["lightgbm", "extratrees", "logreg"]
    V = np.stack([d[f"{n}_verdict"].astype(int) for n in names], axis=1)
    q = d["quorum_verdict"].astype(int)
    wrong = V != y[:, None]
    qwrong = q != y
    nwrong = wrong.sum(axis=1)
    fp = (V == 1) & (y[:, None] == 0)
    fn = (V == 0) & (y[:, None] == 1)

    # Families of false negatives on the best single detector (if metadata present)
    top_families: dict[str, list[list[Any]]] = {}
    try:
        meta = pd.read_csv(config.DATA_RAW / "bodmas_metadata.csv")
        fam = meta["family"].reindex(d["test_idx"]).values
        for name in names:
            mask = wrong[:, names.index(name)] & (y == 1)
            vc = pd.Series(fam[mask]).value_counts().head(6)
            top_families[name] = [[str(k), int(v)] for k, v in vc.items()]
    except Exception:
        pass

    out = {
        "n_test": int(len(y)),
        "errors": {
            "lightgbm": {"fp": int(fp[:, 0].sum()), "fn": int(fn[:, 0].sum()), "total": int(wrong[:, 0].sum())},
            "extratrees": {"fp": int(fp[:, 1].sum()), "fn": int(fn[:, 1].sum()), "total": int(wrong[:, 1].sum())},
            "logreg": {"fp": int(fp[:, 2].sum()), "fn": int(fn[:, 2].sum()), "total": int(wrong[:, 2].sum())},
            "quorum": {
                "fp": int(((q == 1) & (y == 0)).sum()),
                "fn": int(((q == 0) & (y == 1)).sum()),
                "total": int(qwrong.sum()),
            },
        },
        "wrong_detector_distribution": {str(k): int(v) for k, v in enumerate(np.bincount(nwrong, minlength=4))},
        "quorum_errors_by_wrong_detector_count": {
            str(k): int(((nwrong == k) & qwrong).sum()) for k in range(4)
        },
        "pairwise_co_errors": {
            f"{names[i]}+{names[j]}": int((wrong[:, i] & wrong[:, j]).sum())
            for i in range(3)
            for j in range(i + 1, 3)
        },
        "all_three_detectors_wrong": int((nwrong == 3).sum()),
        "any_detector_wrong_samples": int((nwrong >= 1).sum()),
        "quorum_wrong_while_lightgbm_right": int(((~wrong[:, 0]) & qwrong).sum()),
        "lightgbm_wrong_while_quorum_right": int((wrong[:, 0] & ~qwrong).sum()),
        "alone_wrong_counts": {
            names[i]: int((wrong[:, i] & (nwrong == 1)).sum()) for i in range(3)
        },
        "top_fn_families": top_families,
        "note": (
            "Any sample with two or more wrong detectors necessarily produces a quorum error, "
            "so every quorum error is driven by correlated detector mistakes."
        ),
    }
    (config.RESULTS_DIR / "error_analysis.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def fig_error_analysis(ml: dict[str, Any], ea: dict[str, Any]) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.4), gridspec_kw={"width_ratios": [1.45, 1.0]})
    order = ["lightgbm", "extratrees", "logreg", "quorum"]
    fps = [ea["errors"][k]["fp"] for k in order]
    fns = [ea["errors"][k]["fn"] for k in order]
    x = np.arange(len(order))
    b1 = ax1.bar(x, fps, color="#dc2626", width=0.58, label="False positives (benign → malicious)")
    b2 = ax1.bar(x, fns, bottom=fps, color="#f59e0b", width=0.58, label="False negatives (malicious → benign)")
    for i, (a, b) in enumerate(zip(fps, fns)):
        ax1.text(i, a + b + 14, f"{a + b}", ha="center", va="bottom", fontsize=9.5, fontweight="bold")
    ax1.set_xticks(x, [MODEL_LABELS[k] for k in order], rotation=12, ha="right")
    ax1.set_ylabel("Misclassified test samples")
    ax1.set_ylim(0, max(np.add(fps, fns)) * 1.16)
    ax1.set_title("Test errors by detector and by quorum")
    ax1.legend(fontsize=8, loc="upper left")

    dist = ea["wrong_detector_distribution"]
    cats = ["0 wrong", "1 wrong", "2 wrong", "3 wrong"]
    counts = [dist[str(i)] for i in range(4)]
    colors = ["#059669", "#059669", "#dc2626", "#991b1b"]
    bars = ax2.bar(np.arange(4), counts, color=colors, width=0.6)
    for i, (b, v) in enumerate(zip(bars, counts)):
        label = f"{v:,}"
        if i >= 2:
            label += "\nquorum\nerror"
        ax2.text(b.get_x() + b.get_width() / 2, v + 350, label, ha="center", va="bottom", fontsize=8.0)
    ax2.set_xticks(np.arange(4), cats)
    ax2.set_yscale("symlog", linthresh=100)
    ax2.set_ylim(0, max(counts) * 3.5)
    ax2.set_ylabel("Test samples (symlog scale)")
    ax2.set_title("How many detectors are wrong per sample")
    fig.suptitle(
        "Error overlap: quorum errors occur only when at least two detectors are wrong",
        fontsize=12.2,
        fontweight="bold",
        y=1.03,
    )
    save(fig, "fig_error_analysis")


def main() -> None:
    config.ensure_dirs()
    ml = json.loads((config.RESULTS_DIR / "ml_metrics.json").read_text(encoding="utf-8"))
    bench = json.loads((config.RESULTS_DIR / "benchmark.json").read_text(encoding="utf-8"))
    fig_ml_metrics(ml)
    fig_confusion_matrices(ml)
    fig_system_latency_throughput(bench)
    fig_gas_by_position(bench)
    fig_storage(bench)
    ea = error_analysis(ml)
    if ea is not None:
        fig_error_analysis(ml, ea)
        print("Wrote error_analysis.json")
    print("Figures complete.")


if __name__ == "__main__":
    main()
