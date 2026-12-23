"""Central configuration and paths for the AVR project."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from eth_utils import keccak

ROOT = Path(__file__).resolve().parents[1]

DATA_RAW = ROOT / "data" / "raw"
DATA_PROCESSED = ROOT / "data" / "processed"
DATA_FIXTURES = ROOT / "data" / "fixtures"
MODELS_DIR = ROOT / "models"
OFFCHAIN_DIR = ROOT / "offchain"
EVIDENCE_DIR = OFFCHAIN_DIR / "evidence"
ONCHAIN_SQLITE = OFFCHAIN_DIR / "registry.sqlite"
CENTRAL_DIR = OFFCHAIN_DIR / "central"
CENTRAL_EVIDENCE_DIR = CENTRAL_DIR / "evidence"
CENTRAL_SQLITE = CENTRAL_DIR / "central.sqlite"
DEPLOYMENT_PATH = ROOT / "deployments" / "localhost.json"
RESULTS_DIR = ROOT / "experiments" / "results"
FIGURES_DIR = ROOT / "experiments" / "figures"
CHAIN_DIR = ROOT / "chain"
ARTIFACT_PATH = (
    CHAIN_DIR / "artifacts" / "contracts" / "ThreatRegistry.sol" / "ThreatRegistry.json"
)
DEMO_FIXTURES_PATH = DATA_FIXTURES / "demo_samples.json"
MODEL_META_PATH = MODELS_DIR / "model_meta.json"
SPLITS_PATH = DATA_PROCESSED / "splits.npz"
SPLIT_META_PATH = DATA_PROCESSED / "split_meta.json"
TEST_PREDICTIONS_PATH = DATA_PROCESSED / "test_predictions.npz"
EDA_PATH = DATA_PROCESSED / "eda.json"

RPC_URL = os.environ.get("AVR_RPC_URL", "http://127.0.0.1:8545")
RPC_AUTH_USERNAME = os.environ.get("AVR_RPC_AUTH_USERNAME")
RPC_AUTH_PASSWORD = os.environ.get("AVR_RPC_AUTH_PASSWORD")
CHAIN_ID = 31337
QUORUM = 2
SCHEMA_VERSION = 1
RANDOM_SEED = 42
BODMAS_ROWS = 134435
BODMAS_FEATURES = 2381
BODMAS_BENIGN = 77142
BODMAS_MALICIOUS = 57293

# Detector slots. Account index refers to the Hardhat default accounts list:
# index 0 = deployer, 1..3 = detectors, 4 = unregistered demo account.
DETECTORS: list[dict[str, Any]] = [
    {
        "slot": 0,
        "detector_id": "lightgbm",
        "model_id": "lightgbm-v1",
        "display_name": "LightGBM",
        "artifact": "lightgbm-v1.joblib",
        "account_index": 1,
    },
    {
        "slot": 1,
        "detector_id": "extratrees",
        "model_id": "extratrees-v1",
        "display_name": "ExtraTrees",
        "artifact": "extratrees-v1.joblib",
        "account_index": 2,
    },
    {
        "slot": 2,
        "detector_id": "logreg",
        "model_id": "logreg-v1",
        "display_name": "Logistic Regression",
        "artifact": "logreg-v1.joblib",
        "account_index": 3,
    },
]

DETECTOR_BY_ID = {d["detector_id"]: d for d in DETECTORS}
UNAUTHORIZED_ACCOUNT_INDEX = 4
DEPLOYER_ACCOUNT_INDEX = 0


def ensure_dirs() -> None:
    """Create runtime directories if they do not exist."""
    for p in (
        DATA_PROCESSED,
        DATA_FIXTURES,
        MODELS_DIR,
        OFFCHAIN_DIR,
        EVIDENCE_DIR,
        CENTRAL_DIR,
        CENTRAL_EVIDENCE_DIR,
        RESULTS_DIR,
        FIGURES_DIR,
        DEPLOYMENT_PATH.parent,
    ):
        p.mkdir(parents=True, exist_ok=True)


def model_id_bytes32(model_id: str) -> bytes:
    """Map a human-readable model id to the bytes32 value stored on-chain."""
    return keccak(text=model_id)


def load_deployment() -> dict[str, Any]:
    """Load the local deployment config written by the deploy/reset script."""
    if not DEPLOYMENT_PATH.exists():
        raise FileNotFoundError(
            f"No deployment config at {DEPLOYMENT_PATH}. "
            "Start the Hardhat node and run: python scripts/reset_demo.py"
        )
    return json.loads(DEPLOYMENT_PATH.read_text(encoding="utf-8"))


def load_artifact() -> dict[str, Any]:
    """Load the compiled Hardhat artifact for ThreatRegistry."""
    if not ARTIFACT_PATH.exists():
        raise FileNotFoundError(
            f"Missing contract artifact {ARTIFACT_PATH}. "
            "Run `npx hardhat build` inside chain/ first."
        )
    return json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
