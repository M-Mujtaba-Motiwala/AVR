"""Off-chain mirror/index for the on-chain ThreatRegistry.

The chain is authoritative for verdicts and attestations. This SQLite database
holds an off-chain summary and index used by the service and verifier; the
verifier compares these rows against the chain state.
"""
from __future__ import annotations

import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

from . import config


_ENSURED: set[str] = set()
_CONNS: dict[str, sqlite3.Connection] = {}


def _resolve(db_path: Path | None) -> str:
    return str(Path(db_path or config.ONCHAIN_SQLITE).resolve())


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or config.ONCHAIN_SQLITE
    key = _resolve(db_path)
    conn = _CONNS.get(key)
    if conn is not None:
        return conn
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL")
    _CONNS[key] = conn
    return conn


def _close_connection(db_path: Path | None = None) -> None:
    key = _resolve(db_path)
    conn = _CONNS.pop(key, None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def init_db(db_path: Path | None = None) -> None:
    with _connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS samples (
                sample_hash TEXT PRIMARY KEY,
                row_index INTEGER,
                finalized INTEGER NOT NULL,
                verdict INTEGER,
                malicious_votes INTEGER NOT NULL,
                benign_votes INTEGER NOT NULL,
                finalized_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS attestations (
                sample_hash TEXT NOT NULL,
                row_index INTEGER,
                detector_id TEXT NOT NULL,
                detector_address TEXT NOT NULL,
                verdict INTEGER NOT NULL,
                confidence_bps INTEGER NOT NULL,
                model_id TEXT NOT NULL,
                evidence_hash TEXT NOT NULL,
                tx_hash TEXT,
                block_number INTEGER,
                gas_used INTEGER,
                latency_seconds REAL,
                timestamp INTEGER,
                PRIMARY KEY (sample_hash, detector_id)
            );
            """
        )
    _ENSURED.add(_resolve(db_path))


def reset_onchain_state(*, clear_evidence: bool = True) -> None:
    """Delete the off-chain mirror and evidence files for the on-chain registry."""
    config.ensure_dirs()
    _close_connection()
    _ENSURED.discard(_resolve(None))
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(str(config.ONCHAIN_SQLITE) + suffix)
        if p.exists():
            p.unlink()
    if clear_evidence and config.EVIDENCE_DIR.exists():
        shutil.rmtree(config.EVIDENCE_DIR)
    config.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    init_db()


def _ensure_db(db_path: Path | None = None) -> None:
    key = _resolve(db_path)
    if key in _ENSURED and Path(key).exists():
        return
    init_db(db_path)


def record_attestation(
    *,
    sample_hash: str,
    row_index: int | None,
    detector_id: str,
    detector_address: str,
    verdict: int,
    confidence_bps: int,
    model_id: str,
    evidence_hash: str,
    tx_hash: str,
    block_number: int,
    gas_used: int,
    latency_seconds: float,
    timestamp: int,
    db_path: Path | None = None,
) -> None:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO attestations (
                sample_hash, row_index, detector_id, detector_address, verdict,
                confidence_bps, model_id, evidence_hash, tx_hash, block_number,
                gas_used, latency_seconds, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sample_hash, detector_id) DO UPDATE SET
                row_index=excluded.row_index,
                detector_address=excluded.detector_address,
                verdict=excluded.verdict,
                confidence_bps=excluded.confidence_bps,
                model_id=excluded.model_id,
                evidence_hash=excluded.evidence_hash,
                tx_hash=excluded.tx_hash,
                block_number=excluded.block_number,
                gas_used=excluded.gas_used,
                latency_seconds=excluded.latency_seconds,
                timestamp=excluded.timestamp
            """,
            (
                sample_hash.lower(),
                row_index,
                detector_id,
                detector_address.lower(),
                int(verdict),
                int(confidence_bps),
                model_id,
                evidence_hash.lower(),
                tx_hash,
                int(block_number),
                int(gas_used),
                float(latency_seconds),
                int(timestamp),
            ),
        )


def update_summary(
    *,
    sample_hash: str,
    row_index: int | None,
    finalized: bool,
    verdict: int | None,
    malicious_votes: int,
    benign_votes: int,
    finalized_at: int,
    db_path: Path | None = None,
) -> None:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO samples (
                sample_hash, row_index, finalized, verdict, malicious_votes,
                benign_votes, finalized_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sample_hash) DO UPDATE SET
                row_index=excluded.row_index,
                finalized=excluded.finalized,
                verdict=excluded.verdict,
                malicious_votes=excluded.malicious_votes,
                benign_votes=excluded.benign_votes,
                finalized_at=excluded.finalized_at,
                updated_at=excluded.updated_at
            """,
            (
                sample_hash.lower(),
                row_index,
                1 if finalized else 0,
                verdict,
                int(malicious_votes),
                int(benign_votes),
                int(finalized_at),
                int(time.time()),
            ),
        )


def get_summary(sample_hash: str, db_path: Path | None = None) -> dict[str, Any] | None:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM samples WHERE sample_hash = ?", (sample_hash.lower(),)
        ).fetchone()
    if row is None:
        return None
    return {
        "sample_hash": row["sample_hash"],
        "row_index": row["row_index"],
        "finalized": bool(row["finalized"]),
        "verdict": row["verdict"],
        "malicious_votes": int(row["malicious_votes"]),
        "benign_votes": int(row["benign_votes"]),
        "finalized_at": int(row["finalized_at"]),
        "updated_at": int(row["updated_at"]),
    }


def get_attestations(sample_hash: str, db_path: Path | None = None) -> list[dict[str, Any]]:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM attestations WHERE sample_hash = ? ORDER BY detector_id",
            (sample_hash.lower(),),
        ).fetchall()
    return [dict(r) for r in rows]


def list_samples(db_path: Path | None = None) -> list[dict[str, Any]]:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM samples ORDER BY updated_at DESC").fetchall()
    return [
        {
            "sample_hash": r["sample_hash"],
            "row_index": r["row_index"],
            "finalized": bool(r["finalized"]),
            "verdict": r["verdict"],
            "malicious_votes": int(r["malicious_votes"]),
            "benign_votes": int(r["benign_votes"]),
            "finalized_at": int(r["finalized_at"]),
        }
        for r in rows
    ]


def force_summary_fields(
    sample_hash: str,
    *,
    verdict: int | None = None,
    finalized: int | None = None,
    malicious_votes: int | None = None,
    benign_votes: int | None = None,
    db_path: Path | None = None,
) -> None:
    """Directly edit the off-chain summary (used to simulate tampering in demos)."""
    _ensure_db(db_path)
    current = get_summary(sample_hash, db_path)
    if current is None:
        raise KeyError(f"No off-chain summary for {sample_hash}")
    new = dict(current)
    if verdict is not None:
        new["verdict"] = int(verdict)
    if finalized is not None:
        new["finalized"] = bool(finalized)
    if malicious_votes is not None:
        new["malicious_votes"] = int(malicious_votes)
    if benign_votes is not None:
        new["benign_votes"] = int(benign_votes)
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE samples SET verdict=?, finalized=?, malicious_votes=?,
                benign_votes=?, updated_at=?
            WHERE sample_hash=?
            """,
            (
                new["verdict"],
                1 if new["finalized"] else 0,
                new["malicious_votes"],
                new["benign_votes"],
                int(time.time()),
                sample_hash.lower(),
            ),
        )
