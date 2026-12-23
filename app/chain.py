"""Thin web3.py client for the configured RPC endpoint and ThreatRegistry contract."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from web3 import Web3
from web3.exceptions import ContractLogicError, TimeExhausted

from . import config


class ChainError(RuntimeError):
    """Raised when the local chain is unreachable or a transaction fails."""


def _w3(rpc_url: str | None = None) -> Web3:
    request_kwargs: dict[str, Any] = {"timeout": 30}
    username = config.RPC_AUTH_USERNAME
    password = config.RPC_AUTH_PASSWORD
    if username or password:
        if not username or not password:
            raise ChainError("RPC basic authentication requires both username and password.")
        request_kwargs["auth"] = (username, password)
    return Web3(
        Web3.HTTPProvider(
            rpc_url or config.RPC_URL,
            request_kwargs=request_kwargs,
        )
    )


def hex_to_bytes32(value: str | bytes) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        if len(text) != 64:
            raise ValueError(f"Expected 32-byte hex value, got length {len(text)}")
        raw = bytes.fromhex(text)
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


def bytes32_to_hex(value: bytes | str) -> str:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + bytes(value).hex()
    text = str(value).lower()
    return text if text.startswith("0x") else "0x" + text


def _event_to_dict(name: str, args: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"event": name}
    for key, value in dict(args).items():
        if isinstance(value, (bytes, bytearray)):
            out[key] = "0x" + bytes(value).hex()
        else:
            out[key] = value
    return out


def chain_connected(rpc_url: str | None = None) -> bool:
    try:
        return bool(_w3(rpc_url).is_connected())
    except Exception:
        return False


def chain_info(rpc_url: str | None = None) -> dict[str, Any]:
    w3 = _w3(rpc_url)
    if not w3.is_connected():
        raise ChainError(
            f"Cannot reach configured RPC endpoint at {rpc_url or config.RPC_URL}. "
            "For local Hardhat, start it with: cd chain && npx hardhat node. "
            "For hosted access, configure an authenticated ngrok URL."
        )
    return {
        "connected": True,
        "rpc_url": rpc_url or config.RPC_URL,
        "chain_id": int(w3.eth.chain_id),
        "block_number": int(w3.eth.block_number),
        "accounts": list(w3.eth.accounts),
    }


def load_contract(w3: Web3 | None = None, address: str | None = None):
    deployment = config.load_deployment()
    artifact = config.load_artifact()
    contract_address = address or deployment["address"]
    client = w3 or _w3()
    if not client.is_connected():
        raise ChainError(f"Cannot reach configured RPC endpoint at {config.RPC_URL}.")
    code = client.eth.get_code(Web3.to_checksum_address(contract_address))
    if not code:
        raise ChainError(
            f"No contract bytecode at {contract_address}. Run: python scripts/reset_demo.py"
        )
    return client.eth.contract(
        address=Web3.to_checksum_address(contract_address), abi=artifact["abi"]
    )


def deploy_registry(
    *,
    rpc_url: str | None = None,
    deployer_index: int = config.DEPLOYER_ACCOUNT_INDEX,
    detector_indices: tuple[int, int, int] | None = None,
    write_config: bool = True,
) -> dict[str, Any]:
    """Deploy a fresh ThreatRegistry to the local node and save its address."""
    w3 = _w3(rpc_url)
    if not w3.is_connected():
        raise ChainError(
            f"Cannot reach configured RPC endpoint at {rpc_url or config.RPC_URL}. "
            "Start it in another terminal with: cd chain && npx hardhat node"
        )
    artifact = config.load_artifact()
    accounts = list(w3.eth.accounts)
    if len(accounts) < 5:
        raise ChainError("Expected at least 5 unlocked Hardhat accounts.")
    indices = detector_indices or tuple(d["account_index"] for d in config.DETECTORS)
    detectors = [accounts[i] for i in indices]
    deployer = accounts[deployer_index]

    contract_factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    t0 = time.perf_counter()
    tx_hash = contract_factory.constructor(detectors).transact({"from": deployer})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
    if receipt.status != 1:
        raise ChainError("ThreatRegistry deployment transaction reverted.")
    elapsed = time.perf_counter() - t0

    deployment = {
        "address": Web3.to_checksum_address(receipt.contractAddress),
        "chain_id": int(w3.eth.chain_id),
        "rpc_url": rpc_url or config.RPC_URL,
        "deployer": deployer,
        "deployer_index": int(deployer_index),
        "deployment_tx": bytes32_to_hex(receipt.transactionHash),
        "deployment_block": int(receipt.blockNumber),
        "deployment_gas_used": int(receipt.gasUsed),
        "deployment_latency_seconds": elapsed,
        "detectors": [
            {
                "slot": slot,
                "detector_id": det["detector_id"],
                "model_id": det["model_id"],
                "display_name": det["display_name"],
                "address": accounts[indices[slot]],
                "account_index": int(indices[slot]),
            }
            for slot, det in enumerate(config.DETECTORS)
        ],
        "unauthorized_account_index": config.UNAUTHORIZED_ACCOUNT_INDEX,
        "unauthorized_account": accounts[config.UNAUTHORIZED_ACCOUNT_INDEX],
        "deployed_at": int(time.time()),
    }
    if write_config:
        config.DEPLOYMENT_PATH.parent.mkdir(parents=True, exist_ok=True)
        config.DEPLOYMENT_PATH.write_text(
            __import__("json").dumps(deployment, indent=2), encoding="utf-8"
        )
    return deployment


def detector_addresses(deployment: dict[str, Any] | None = None) -> list[str]:
    dep = deployment or config.load_deployment()
    return [d["address"] for d in dep["detectors"]]


def attest_onchain(
    *,
    contract: Any,
    from_address: str,
    sample_hash: str,
    verdict: int,
    confidence_bps: int,
    model_id: str,
    evidence_hash: str,
    client: Web3 | None = None,
) -> dict[str, Any]:
    """Submit one attestation from an unlocked detector account and return receipt info."""
    w3 = client or _w3()
    fn = contract.functions.attest(
        hex_to_bytes32(sample_hash),
        int(verdict),
        int(confidence_bps),
        hex_to_bytes32(hex_model_id(model_id)),
        hex_to_bytes32(evidence_hash),
    )
    t0 = time.perf_counter()
    try:
        gas_estimate = int(fn.estimate_gas({"from": from_address}))
        gas_estimate_seconds = time.perf_counter() - t0
        t_send = time.perf_counter()
        tx_hash = fn.transact({"from": from_address, "gas": gas_estimate})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
        receipt_perf_counter = time.perf_counter()
        confirmation_seconds = receipt_perf_counter - t_send
    except ContractLogicError as exc:
        raise ChainError(_clean_revert(exc)) from exc
    except TimeExhausted as exc:
        raise ChainError("Timed out waiting for the local Hardhat transaction receipt.") from exc
    latency = time.perf_counter() - t0
    if receipt.status != 1:
        raise ChainError("Attestation transaction reverted.")

    events: list[dict[str, Any]] = []
    import warnings

    for ev_name in ("AttestationSubmitted", "VerdictFinalized"):
        event_cls = getattr(contract.events, ev_name)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                for ev in event_cls().process_receipt(receipt):
                    events.append(_event_to_dict(ev_name, ev["args"]))
        except Exception:
            # Event decoding failures should not hide a successful receipt.
            continue

    return {
        "tx_hash": bytes32_to_hex(receipt.transactionHash),
        "block_number": int(receipt.blockNumber),
        "gas_used": int(receipt.gasUsed),
        "gas_estimate": gas_estimate,
        "effective_gas_price": int(getattr(receipt, "effective_gas_price", 0) or 0),
        "status": int(receipt.status),
        "latency_seconds": float(latency),
        "confirmation_seconds": float(confirmation_seconds),
        "gas_estimate_seconds": float(gas_estimate_seconds),
        "send_perf_counter": float(t_send),
        "receipt_perf_counter": float(receipt_perf_counter),
        "from": from_address,
        "events": events,
    }


def _clean_revert(exc: Exception) -> str:
    import re

    text = str(exc)
    # web3 ContractLogicError often wraps ('reason', 'data'); extract the reason.
    m = re.search(r"reverted with reason string ['\"]([^'\"]+)['\"]", text)
    if m:
        return f"Reverted: {m.group(1)}"
    if "execution reverted" in text.lower() or "revert" in text.lower():
        return "Reverted by contract"
    return text.replace("\n", " ")[:500]


def short_tx_error(message: str) -> str:
    """Extract just the reason phrase from a verbose ChainError message."""
    import re

    m = re.search(r"Reverted: ([^.\n]+)", message)
    if m:
        return f"Reverted: {m.group(1)}"
    return message


def hex_model_id(model_id: str) -> str:
    """bytes32 hex for a human-readable model id (keccak256 of UTF-8 text)."""
    raw = config.model_id_bytes32(model_id)
    return "0x" + raw.hex()


def get_verdict(contract: Any, sample_hash: str) -> dict[str, Any]:
    finalized, verdict, malicious_votes, benign_votes, finalized_at = (
        contract.functions.getVerdict(hex_to_bytes32(sample_hash)).call()
    )
    finalized = bool(finalized)
    return {
        "finalized": finalized,
        "verdict": int(verdict) if finalized else None,
        "raw_verdict": int(verdict),
        "verdict_label": (
            ("malicious" if int(verdict) == 1 else "benign") if finalized else "unfinalized"
        ),
        "malicious_votes": int(malicious_votes),
        "benign_votes": int(benign_votes),
        "finalized_at": int(finalized_at),
    }


def get_attestation(contract: Any, sample_hash: str, detector: str) -> dict[str, Any]:
    exists, verdict, confidence_bps, model_id, evidence_hash, timestamp = (
        contract.functions.getAttestation(
            hex_to_bytes32(sample_hash), Web3.to_checksum_address(detector)
        ).call()
    )
    return {
        "exists": bool(exists),
        "verdict": int(verdict) if exists else None,
        "confidence_bps": int(confidence_bps) if exists else None,
        "model_id": bytes32_to_hex(model_id) if exists else None,
        "evidence_hash": bytes32_to_hex(evidence_hash) if exists else None,
        "timestamp": int(timestamp) if exists else None,
    }


def read_all_attestations(contract: Any, sample_hash: str) -> list[dict[str, Any]]:
    deployment = config.load_deployment()
    rows: list[dict[str, Any]] = []
    for det in deployment["detectors"]:
        att = get_attestation(contract, sample_hash, det["address"])
        rows.append(
            {
                "slot": det["slot"],
                "detector_id": det["detector_id"],
                "display_name": det["display_name"],
                "model_id_name": det["model_id"],
                "detector_address": det["address"],
                **att,
            }
        )
    return rows


def artifact_exists() -> bool:
    return Path(config.ARTIFACT_PATH).exists()
