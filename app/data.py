"""BODMAS dataset loading, validation and deterministic split creation."""
from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from . import config

_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_VIRUSSHARE_RE = re.compile(r"^VirusShare_[0-9a-f]{32}$")


def canonical_sample_hash(raw_id: str) -> str:
    """Return a 64-hex sample identifier for on-chain use.

    BODMAS metadata contains 134,428 SHA-256 values and 7 benign rows whose
    metadata ID is a non-SHA ``VirusShare_<32 hex>`` placeholder. For those
    rows only, a deterministic domain-separated SHA-256 of the metadata ID is
    used so every row has a stable 64-hex identifier. The mapping is recorded
    in the row info / evidence and documented in the data card.
    """
    raw = str(raw_id).strip()
    if _SHA_RE.match(raw.lower()):
        return raw.lower()
    if _VIRUSSHARE_RE.match(raw):
        return hashlib.sha256(("bodmas-virusshare-id:" + raw).encode("utf-8")).hexdigest()
    raise ValueError(f"Unrecognised BODMAS sample identifier: {raw!r}")


def is_sha256_id(raw_id: str) -> bool:
    return bool(_SHA_RE.match(str(raw_id).strip().lower()))


@lru_cache(maxsize=1)
def load_canonical_hashes() -> np.ndarray:
    """Canonical 64-hex sample identifiers aligned with the feature rows."""
    meta = load_metadata()
    return np.asarray(
        [canonical_sample_hash(v) for v in meta["sha"].astype(str)], dtype=object
    )


@lru_cache(maxsize=1)
def load_bodmas() -> tuple[np.ndarray, np.ndarray]:
    """Load BODMAS feature matrix (float32) and labels (int32).

    Only pre-extracted static feature vectors are loaded; no binaries exist
    in this project.
    """
    npz_path = config.DATA_RAW / "bodmas.npz"
    if not npz_path.exists():
        raise FileNotFoundError(
            f"{npz_path} not found. Run scripts/download_data.py or download "
            "bodmas.npz and bodmas_metadata.csv from the official BODMAS page."
        )
    data = np.load(npz_path, allow_pickle=False)
    X = np.asarray(data["X"], dtype=np.float32)
    y = np.asarray(data["y"], dtype=np.int32)
    return X, y


@lru_cache(maxsize=1)
def load_metadata() -> pd.DataFrame:
    """Load the BODMAS metadata table (sha, timestamp, family)."""
    path = config.DATA_RAW / "bodmas_metadata.csv"
    if not path.exists():
        raise FileNotFoundError(f"{path} not found.")
    return pd.read_csv(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_data() -> dict[str, Any]:
    """Validate the BODMAS primary data files and return an EDA summary."""
    X, y = load_bodmas()
    meta = load_metadata()

    checks: dict[str, Any] = {}
    checks["x_shape"] = list(X.shape)
    checks["x_shape_ok"] = tuple(X.shape) == (config.BODMAS_ROWS, config.BODMAS_FEATURES)
    checks["x_dtype"] = str(X.dtype)
    checks["y_dtype"] = str(y.dtype)
    checks["labels"] = sorted(int(v) for v in np.unique(y))
    checks["labels_ok"] = checks["labels"] == [0, 1]
    checks["n_benign"] = int((y == 0).sum())
    checks["n_malicious"] = int((y == 1).sum())
    checks["class_counts_ok"] = (
        checks["n_benign"] == config.BODMAS_BENIGN
        and checks["n_malicious"] == config.BODMAS_MALICIOUS
    )
    checks["finite_features"] = bool(np.isfinite(X).all())
    checks["feature_min"] = float(X.min())
    checks["feature_max"] = float(X.max())

    checks["metadata_shape"] = list(meta.shape)
    checks["metadata_columns"] = list(meta.columns)
    checks["metadata_columns_ok"] = list(meta.columns) == ["sha", "timestamp", "family"]
    checks["metadata_rows_match"] = len(meta) == len(X)
    shas = meta["sha"].astype(str).str.lower()
    raw_ids = meta["sha"].astype(str)
    sha_like = shas.map(lambda s: bool(_SHA_RE.match(s)))
    placeholder_like = raw_ids.map(lambda s: bool(_VIRUSSHARE_RE.match(s)))
    checks["sha_format_ok"] = bool((sha_like | placeholder_like).all())
    checks["n_sha256_ids"] = int(sha_like.sum())
    checks["n_placeholder_ids"] = int((~sha_like).sum())
    checks["placeholder_ids"] = shas[~sha_like].tolist()
    checks["placeholder_policy"] = (
        "Non-SHA VirusShare_<32 hex> metadata IDs are mapped to "
        "sha256('bodmas-virusshare-id:' + id); all other rows use their SHA-256."
    )
    canonical = [canonical_sample_hash(s) for s in meta["sha"].astype(str)]
    checks["canonical_ids_unique"] = len(set(canonical)) == len(canonical)
    checks["n_unique_sha"] = len(set(canonical))

    # Family should be empty only for benign samples (sanity check, not used as label).
    family_present = meta["family"].notna()
    checks["family_consistent_with_label"] = bool(
        ((family_present) == (y == 1)).mean() == 1.0
    )
    checks["malicious_with_family"] = int(((y == 1) & family_present).sum())
    checks["benign_without_family"] = int(((y == 0) & ~family_present).sum())
    checks["n_families"] = int(meta.loc[family_present, "family"].nunique())

    files: dict[str, Any] = {}
    for name in ("bodmas.npz", "bodmas_metadata.csv"):
        p = config.DATA_RAW / name
        if p.exists():
            files[name] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}
    checks["files"] = files

    required = [
        "x_shape_ok",
        "labels_ok",
        "class_counts_ok",
        "finite_features",
        "metadata_columns_ok",
        "metadata_rows_match",
        "sha_format_ok",
        "canonical_ids_unique",
    ]
    checks["all_required_checks_passed"] = all(checks[k] for k in required)

    config.DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    config.EDA_PATH.write_text(json.dumps(checks, indent=2), encoding="utf-8")
    return checks


def make_splits(seed: int = config.RANDOM_SEED) -> dict[str, Any]:
    """Create a stratified 70/10/20 train/validation/test split and save indices."""
    _, y = load_bodmas()
    indices = np.arange(len(y))

    train_idx, temp_idx = train_test_split(
        indices, test_size=0.30, random_state=seed, stratify=y
    )
    # Of the 30% temp pool, one third (10% of total) is validation and two thirds (20%) test.
    val_idx, test_idx = train_test_split(
        temp_idx, test_size=2.0 / 3.0, random_state=seed, stratify=y[temp_idx]
    )

    assert len(np.intersect1d(train_idx, val_idx)) == 0
    assert len(np.intersect1d(train_idx, test_idx)) == 0
    assert len(np.intersect1d(val_idx, test_idx)) == 0
    assert len(train_idx) + len(val_idx) + len(test_idx) == len(y)

    config.DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    np.savez(
        config.SPLITS_PATH,
        train=train_idx.astype(np.int64),
        val=val_idx.astype(np.int64),
        test=test_idx.astype(np.int64),
    )

    def counts(idx: np.ndarray) -> dict[str, Any]:
        return {
            "n": int(len(idx)),
            "benign": int((y[idx] == 0).sum()),
            "malicious": int((y[idx] == 1).sum()),
        }

    meta = {
        "dataset": "BODMAS",
        "seed": seed,
        "strategy": "stratified random 70/10/20",
        "train": counts(train_idx),
        "val": counts(val_idx),
        "test": counts(test_idx),
    }
    config.SPLIT_META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def load_splits() -> dict[str, np.ndarray]:
    if not config.SPLITS_PATH.exists():
        raise FileNotFoundError(
            f"Missing {config.SPLITS_PATH}. Run: python scripts/make_splits.py"
        )
    data = np.load(config.SPLITS_PATH)
    return {k: np.asarray(data[k], dtype=np.int64) for k in ("train", "val", "test")}


def sample_hash_for_index(index: int) -> str:
    """Return the canonical 64-hex sample identifier for a dataset row."""
    meta = load_metadata()
    return canonical_sample_hash(str(meta.iloc[int(index)]["sha"]))


def sample_row_info(index: int) -> dict[str, Any]:
    """Return display-safe metadata for a dataset row (no feature vectors)."""
    _, y = load_bodmas()
    meta = load_metadata()
    row = meta.iloc[int(index)]
    family = row["family"]
    raw_id = str(row["sha"])
    sample_hash = canonical_sample_hash(raw_id)
    return {
        "row_index": int(index),
        "sample_hash": sample_hash,
        "sha256": sample_hash,
        "metadata_id": raw_id,
        "id_kind": "sha256" if is_sha256_id(raw_id) else "derived_from_non_sha_metadata_id",
        "timestamp": str(row["timestamp"]),
        "family": None if pd.isna(family) else str(family),
        "true_label": int(y[int(index)]),
        "true_label_name": "malicious" if int(y[int(index)]) == 1 else "benign",
    }
