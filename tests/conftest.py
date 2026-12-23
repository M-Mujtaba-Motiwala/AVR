"""Shared pytest configuration for the AVR prototype tests."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import chain, config  # noqa: E402


def chain_reachable() -> bool:
    try:
        info = chain.chain_info()
        return bool(info["connected"])
    except Exception:
        return False


requires_chain = pytest.mark.skipif(
    not chain_reachable(),
    reason="Local Hardhat node not reachable at 127.0.0.1:8545; start it with `cd chain && npx hardhat node`.",
)


@pytest.fixture(scope="session")
def project_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def fixtures() -> dict:
    import json

    return json.loads(config.DEMO_FIXTURES_PATH.read_text(encoding="utf-8"))
