"""Service layer: live detection, evidence preparation, and registry submission."""
from __future__ import annotations

import time
from typing import Any

import numpy as np

from . import (
    chain as chain_client,
    config,
    data,
    evidence,
    ml,
    registry_central,
    registry_onchain,
    verify,
)


class ServiceError(RuntimeError):
    """User-facing service error (chain unavailable, duplicate, tamper, etc.)."""


# ---------------------------------------------------------------------------
# Analysis and evidence
# ---------------------------------------------------------------------------
def load_feature_row(row_index: int) -> np.ndarray:
    X, _ = data.load_bodmas()
    return X[int(row_index)]


def analyze_sample(row_index: int) -> dict[str, Any]:
    """Run all three detectors on one held-out row (no writes)."""
    info = data.sample_row_info(row_index)
    row = load_feature_row(row_index)
    detections = ml.detect_one(row)
    quorum = ml.summarize_quorum(detections)
    return {"sample": info, "detections": detections, "quorum": quorum}


def prepare_evidence(
    analysis: dict[str, Any],
    detection: dict[str, Any],
    *,
    root=None,
) -> dict[str, Any]:
    """Return evidence record/hash for a detection, reusing an identical file."""
    root = root or config.EVIDENCE_DIR
    sample = analysis["sample"]
    path = evidence.evidence_path(sample["sample_hash"], detection["detector_id"], root=root)
    if path.exists():
        existing_record, raw, digest = evidence.read_evidence(
            sample["sample_hash"], detection["detector_id"], root=root
        )  # type: ignore[misc]
        expected = {
            "sample_sha256": sample["sample_hash"],
            "row_index": sample["row_index"],
            "detector_id": detection["detector_id"],
            "model_id": detection["model_id"],
            "p_malicious_bps": detection["p_malicious_bps"],
            "threshold_bps": detection["threshold_bps"],
            "verdict": detection["verdict"],
            "confidence_bps": detection["confidence_bps"],
        }
        mismatched = [k for k, v in expected.items() if existing_record.get(k) != v]
        if mismatched:
            raise ServiceError(
                f"Existing evidence {path} does not match the current detection "
                f"({', '.join(mismatched)}). Reset demo state before reusing this sample."
            )
        # Only accept canonical bytes as a reusable commitment.
        if evidence.canonical_json_bytes(existing_record) != raw:
            raise ServiceError(f"Existing evidence file {path} is not canonical JSON. Reset state first.")
        return {
            **{k: detection[k] for k in ("detector_id", "display_name", "model_id", "verdict", "confidence_bps")},
            "p_malicious_bps": detection["p_malicious_bps"],
            "threshold_bps": detection["threshold_bps"],
            "evidence_path": str(path),
            "evidence_hash": digest,
            "evidence_record": existing_record,
            "evidence_reused": True,
        }

    record = evidence.build_evidence_record(
        sample_hash=sample["sample_hash"],
        row_index=sample["row_index"],
        detector_id=detection["detector_id"],
        model_id=detection["model_id"],
        p_malicious_bps=detection["p_malicious_bps"],
        threshold_bps=detection["threshold_bps"],
        verdict=detection["verdict"],
        confidence_bps=detection["confidence_bps"],
        generated_at=int(time.time()),
    )
    path, raw, digest = evidence.write_evidence(record, root=root)
    return {
        **{k: detection[k] for k in ("detector_id", "display_name", "model_id", "verdict", "confidence_bps")},
        "p_malicious_bps": detection["p_malicious_bps"],
        "threshold_bps": detection["threshold_bps"],
        "evidence_path": str(path),
        "evidence_hash": digest,
        "evidence_record": record,
        "evidence_reused": False,
    }


def prepare_sample_evidence(
    analysis: dict[str, Any], *, root=None
) -> list[dict[str, Any]]:
    return [prepare_evidence(analysis, det, root=root) for det in analysis["detections"]]


def _event_timestamp(tx_result: dict[str, Any]) -> int:
    for ev in tx_result.get("events", []):
        if ev.get("event") == "AttestationSubmitted":
            return int(ev["timestamp"])
    return int(time.time())


# ---------------------------------------------------------------------------
# On-chain flow
# ---------------------------------------------------------------------------
def attest_sample_onchain(row_index: int, *, client: Any | None = None) -> dict[str, Any]:
    """Analyse a sample, write evidence, and submit three detector attestations."""
    analysis = analyze_sample(row_index)
    sample = analysis["sample"]
    sample_hash = sample["sample_hash"]

    try:
        deployment = config.load_deployment()
        contract = chain_client.load_contract(client)
    except Exception as exc:
        raise ServiceError(str(exc)) from exc

    evidence_bundle = prepare_sample_evidence(analysis, root=config.EVIDENCE_DIR)
    tx_results: list[dict[str, Any]] = []
    try:
        for idx, (det, ev) in enumerate(zip(analysis["detections"], evidence_bundle)):
            det_cfg = deployment["detectors"][idx]
            assert det_cfg["detector_id"] == det["detector_id"]
            tx = chain_client.attest_onchain(
                contract=contract,
                from_address=det_cfg["address"],
                sample_hash=sample_hash,
                verdict=det["verdict"],
                confidence_bps=det["confidence_bps"],
                model_id=det["model_id"],
                evidence_hash=ev["evidence_hash"],
                client=client,
            )
            tx_results.append(tx)

            registry_onchain.record_attestation(
                sample_hash=sample_hash,
                row_index=sample["row_index"],
                detector_id=det["detector_id"],
                detector_address=det_cfg["address"],
                verdict=det["verdict"],
                confidence_bps=det["confidence_bps"],
                model_id=det["model_id"],
                evidence_hash=ev["evidence_hash"],
                tx_hash=tx["tx_hash"],
                block_number=tx["block_number"],
                gas_used=tx["gas_used"],
                latency_seconds=tx["latency_seconds"],
                timestamp=_event_timestamp(tx),
            )
            chain_verdict = chain_client.get_verdict(contract, sample_hash)
            registry_onchain.update_summary(
                sample_hash=sample_hash,
                row_index=sample["row_index"],
                finalized=chain_verdict["finalized"],
                verdict=chain_verdict["verdict"],
                malicious_votes=chain_verdict["malicious_votes"],
                benign_votes=chain_verdict["benign_votes"],
                finalized_at=chain_verdict["finalized_at"],
            )
    except chain_client.ChainError as exc:
        raise ServiceError(
            f"On-chain attestation failed: {exc}. "
            f"({len(tx_results)} of 3 attestations succeeded before the failure.)"
        ) from exc

    final_verdict = chain_client.get_verdict(contract, sample_hash)
    attestations = chain_client.read_all_attestations(contract, sample_hash)
    verification = verify.verify_sample(sample_hash, row_index=sample["row_index"], client=client)
    return {
        "mode": "onchain",
        "analysis": analysis,
        "sample": sample,
        "evidence": evidence_bundle,
        "transactions": tx_results,
        "verdict": final_verdict,
        "attestations": attestations,
        "verification": verification,
        "row_index": int(row_index),
    }


# ---------------------------------------------------------------------------
# Centralized baseline flow
# ---------------------------------------------------------------------------
def attest_sample_central(row_index: int) -> dict[str, Any]:
    """Same detections and evidence, written to the trusted SQLite baseline."""
    analysis = analyze_sample(row_index)
    sample = analysis["sample"]
    sample_hash = sample["sample_hash"]
    try:
        deployment = config.load_deployment()
        addresses = {d["detector_id"]: d["address"] for d in deployment["detectors"]}
    except Exception:
        addresses = {}
    evidence_bundle = prepare_sample_evidence(analysis, root=config.CENTRAL_EVIDENCE_DIR)

    timings: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for det, ev in zip(analysis["detections"], evidence_bundle):
        did = det["detector_id"]
        timestamp = int(time.time())
        t0 = time.perf_counter()
        registry_central.record_central_attestation(
            sample_hash=sample_hash,
            row_index=sample["row_index"],
            detector_id=did,
            detector_address=addresses.get(did, "central-admin"),
            verdict=det["verdict"],
            confidence_bps=det["confidence_bps"],
            model_id=det["model_id"],
            evidence_hash=ev["evidence_hash"],
            timestamp=timestamp,
        )
        elapsed = time.perf_counter() - t0
        timings.append({"detector_id": did, "latency_seconds": elapsed})
        rows.append(
            {
                "detector_id": did,
                "verdict": det["verdict"],
                "confidence_bps": det["confidence_bps"],
                "model_id": det["model_id"],
                "evidence_hash": ev["evidence_hash"],
                "timestamp": timestamp,
            }
        )
    t0 = time.perf_counter()
    summary = registry_central.finalize_central(sample_hash, sample["row_index"])
    finalize_latency = time.perf_counter() - t0
    assert summary is not None
    return {
        "mode": "centralized",
        "analysis": analysis,
        "sample": sample,
        "evidence": evidence_bundle,
        "attestations": rows,
        "verdict": summary,
        "timings": {"attestations": timings, "finalize_seconds": finalize_latency},
        "row_index": int(row_index),
    }


# ---------------------------------------------------------------------------
# Probe helpers for the dashboard
# ---------------------------------------------------------------------------
def unauthorized_attest_probe(sample_hash: str, *, client: Any | None = None) -> dict[str, Any]:
    """Try to attest from the unregistered account; expected to revert."""
    try:
        deployment = config.load_deployment()
        contract = chain_client.load_contract(client)
        outsider = deployment["unauthorized_account"]
        model_id = config.DETECTORS[0]["model_id"]
        evidence_hash = "0x" + "11" * 32
        chain_client.attest_onchain(
            contract=contract,
            from_address=outsider,
            sample_hash=sample_hash,
            verdict=1,
            confidence_bps=9000,
            model_id=model_id,
            evidence_hash=evidence_hash,
            client=client,
        )
    except chain_client.ChainError as exc:
        return {"reverted": True, "reason": str(exc)}
    except Exception as exc:
        return {"reverted": True, "reason": str(exc)}
    return {"reverted": False, "reason": "UNEXPECTED: unauthorized attestation succeeded"}


def duplicate_attest_probe(row_index: int, detector_index: int = 0, *, client: Any | None = None) -> dict[str, Any]:
    """After an attestation exists, try to resubmit from the same detector (must revert)."""
    analysis = analyze_sample(row_index)
    sample_hash = analysis["sample"]["sample_hash"]
    try:
        deployment = config.load_deployment()
        contract = chain_client.load_contract(client)
        det = deployment["detectors"][detector_index]
        det_result = analysis["detections"][detector_index]
        ev = prepare_evidence(analysis, det_result, root=config.EVIDENCE_DIR)
        chain_client.attest_onchain(
            contract=contract,
            from_address=det["address"],
            sample_hash=sample_hash,
            verdict=det_result["verdict"],
            confidence_bps=det_result["confidence_bps"],
            model_id=det_result["model_id"],
            evidence_hash=ev["evidence_hash"],
            client=client,
        )
    except chain_client.ChainError as exc:
        return {"reverted": True, "reason": str(exc)}
    except Exception as exc:
        return {"reverted": True, "reason": str(exc)}
    return {"reverted": False, "reason": "UNEXPECTED: duplicate attestation succeeded"}
