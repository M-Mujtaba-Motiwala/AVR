"""Reset both registries, clear demo evidence, and deploy a fresh ThreatRegistry.

Requires a running local Hardhat node:
    cd chain && npx hardhat node
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import chain, config, registry_central, registry_onchain  # noqa: E402


def main() -> None:
    config.ensure_dirs()
    info = chain.chain_info()
    print(f"Connected to chain {info['chain_id']} at {info['rpc_url']} (block {info['block_number']}).")

    registry_onchain.reset_onchain_state()
    registry_central.reset_central_state()
    backup = config.OFFCHAIN_DIR / "_tamper_backup"
    if backup.exists():
        shutil.rmtree(backup)

    deployment = chain.deploy_registry()
    print(f"Deployed ThreatRegistry at {deployment['address']} in block {deployment['deployment_block']}")
    print(f"Deployment gas: {deployment['deployment_gas_used']:,}")
    for det in deployment["detectors"]:
        print(f"  {det['model_id']:15s} {det['address']}  (account index {det['account_index']})")
    print(f"  unauthorized      {deployment['unauthorized_account']}  (account index {deployment['unauthorized_account_index']})")
    print(f"State reset: {config.ONCHAIN_SQLITE.name}, {config.CENTRAL_SQLITE.name}, evidence dirs cleared.")
    print(json.dumps({"address": deployment["address"], "chain_id": deployment["chain_id"]}))


if __name__ == "__main__":
    main()
