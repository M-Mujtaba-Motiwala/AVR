"""Canonical evidence records and keccak256 commitments."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from eth_utils import keccak

from . import config


class EvidenceExistsError(FileExistsError):
    """Raised when an evidence file already exists with different content."""


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding used for on-chain evidence commitments.

    Rules: sorted keys, compact separators, ASCII-only output, UTF-8 bytes.
    All numeric fields in the evidence schema are integers, so there is no
    float-formatting ambiguity between Python and JavaScript.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def keccak256_hex(data: bytes) -> str:
    """Return a lowercase 0x-prefixed keccak256 hash of raw bytes."""
    return "0x" + keccak(data).hex()


def evidence_hash(record: dict[str, Any]) -> str:
    return keccak256_hex(canonical_json_bytes(record))


def make_model_id_bytes32(model_id: str) -> bytes:
    return config.model_id_bytes32(model_id)


def build_evidence_record(
    *,
    sample_hash: str,
    row_index: int,
    detector_id: str,
    model_id: str,
    p_malicious_bps: int,
    threshold_bps: int,
    verdict: int,
    confidence_bps: int,
    generated_at: int,
) -> dict[str, Any]:
    """Build the canonical evidence record stored off-chain and hashed on-chain."""
    sample_hash = sample_hash.lower()
    if not (len(sample_hash) == 64 and all(c in "0123456789abcdef" for c in sample_hash)):
        raise ValueError(f"invalid sample hash: {sample_hash!r}")
    if verdict not in (0, 1):
        raise ValueError("verdict must be 0 or 1")
    if not (0 <= p_malicious_bps <= 10000):
        raise ValueError("p_malicious_bps must be in [0, 10000]")
    if not (0 <= threshold_bps <= 10000):
        raise ValueError("threshold_bps must be in [0, 10000]")
    if not (0 <= confidence_bps <= 10000):
        raise ValueError("confidence_bps must be in [0, 10000]")
    return {
        "schema_version": config.SCHEMA_VERSION,
        "sample_sha256": sample_hash,
        "row_index": int(row_index),
        "detector_id": detector_id,
        "model_id": model_id,
        "p_malicious_bps": int(p_malicious_bps),
        "threshold_bps": int(threshold_bps),
        "verdict": int(verdict),
        "confidence_bps": int(confidence_bps),
        "feature_source": "BODMAS static feature vector (2381 dims); no binary handled",
        "generated_at": int(generated_at),
    }


def evidence_path(
    sample_hash: str, detector_id: str, root: Path | None = None
) -> Path:
    base = (root or config.EVIDENCE_DIR) / sample_hash.lower()
    return base / f"{detector_id}.json"


def encode_record(record: dict[str, Any]) -> bytes:
    return canonical_json_bytes(record)


def decode_record(data: bytes) -> dict[str, Any]:
    return json.loads(data.decode("utf-8"))


def write_evidence(
    record: dict[str, Any], root: Path | None = None, *, overwrite: bool = False
) -> tuple[Path, bytes, str]:
    """Write exact canonical evidence bytes and return (path, bytes, keccak hash).

    Refuses to overwrite an existing file unless the bytes are identical or
    overwrite=True, preventing accidental invalidation of on-chain anchors.
    """
    data = encode_record(record)
    digest = keccak256_hex(data)
    path = evidence_path(record["sample_sha256"], record["detector_id"], root)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        existing = path.read_bytes()
        if existing != data:
            raise EvidenceExistsError(
                f"Evidence file {path} already exists with different content. "
                "Reset demo state or use a fresh sample."
            )
        return path, existing, keccak256_hex(existing)
    path.write_bytes(data)
    return path, data, digest


def read_evidence(
    sample_hash: str, detector_id: str, root: Path | None = None
) -> tuple[dict[str, Any], bytes, str] | None:
    path = evidence_path(sample_hash, detector_id, root)
    if not path.exists():
        return None
    data = path.read_bytes()
    record = decode_record(data)
    return record, data, keccak256_hex(data)
