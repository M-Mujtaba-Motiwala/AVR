"""Centralized SQLite baseline registry with the same detectors and evidence.

A single trusted operator/service is the only writer. There is no independent
anchor: rows can be silently overwritten or edited by the operator. This module
exists purely as the non-blockchain comparison baseline.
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
    return str(Path(db_path or config.CENTRAL_SQLITE).resolve())


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    """Return a persistent connection to the registry database.

    A real centralized service keeps a connection open rather than reopening and
    closing SQLite for every row (closing the last connection checkpoints the WAL
    and dominates write latency on slow disks). The same connection is reused by
    all operations; ``with _connect() as conn`` commits/rolls back without closing.
    """
    path = db_path or config.CENTRAL_SQLITE
    key = _resolve(db_path)
    conn = _CONNS.get(key)
    if conn is not None:
        return conn
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # Local baseline durability choice: WAL + NORMAL avoids a full fsync per row on
    # slow external disks while keeping the baseline a fair local DB comparison.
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


def _ensure_db(db_path: Path | None = None) -> None:
    key = _resolve(db_path)
    if key in _ENSURED and Path(key).exists():
        return
    init_db(db_path)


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
                timestamp INTEGER NOT NULL,
                PRIMARY KEY (sample_hash, detector_id)
            );
            """
        )
    _ENSURED.add(_resolve(db_path))


def reset_central_state(*, clear_evidence: bool = True) -> None:
    config.ensure_dirs()
    _close_connection()
    _ENSURED.discard(_resolve(None))
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(str(config.CENTRAL_SQLITE) + suffix)
        if p.exists():
            p.unlink()
    if clear_evidence and config.CENTRAL_EVIDENCE_DIR.exists():
        shutil.rmtree(config.CENTRAL_EVIDENCE_DIR)
    config.CENTRAL_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    init_db()


def record_central_attestation(
    *,
    sample_hash: str,
    row_index: int | None,
    detector_id: str,
    detector_address: str,
    verdict: int,
    confidence_bps: int,
    model_id: str,
    evidence_hash: str,
    timestamp: int,
    db_path: Path | None = None,
) -> None:
    """Trusted service writes/replaces an attestation row without quorum checks."""
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO attestations (
                sample_hash, row_index, detector_id, detector_address, verdict,
                confidence_bps, model_id, evidence_hash, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sample_hash, detector_id) DO UPDATE SET
                row_index=excluded.row_index,
                detector_address=excluded.detector_address,
                verdict=excluded.verdict,
                confidence_bps=excluded.confidence_bps,
                model_id=excluded.model_id,
                evidence_hash=excluded.evidence_hash,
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
                int(timestamp),
            ),
        )


def finalize_central(sample_hash: str, row_index: int | None = None, db_path: Path | None = None) -> dict[str, Any]:
    """Compute the 2-of-3 summary from current rows as the trusted service would."""
    _ensure_db(db_path)
    atts = get_central_attestations(sample_hash, db_path)
    malicious = sum(1 for a in atts if int(a["verdict"]) == 1)
    benign = sum(1 for a in atts if int(a["verdict"]) == 0)
    finalized = malicious >= config.QUORUM or benign >= config.QUORUM
    verdict: int | None = None
    if malicious >= config.QUORUM:
        verdict = 1
    elif benign >= config.QUORUM:
        verdict = 0
    now = int(time.time())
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
                malicious,
                benign,
                now if finalized else 0,
                now,
            ),
        )
    return get_central_summary(sample_hash, db_path)  # type: ignore[return-value]


def get_central_summary(sample_hash: str, db_path: Path | None = None) -> dict[str, Any] | None:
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
        "verdict_label": (
            ("malicious" if row["verdict"] == 1 else "benign")
            if row["finalized"] and row["verdict"] is not None
            else "unfinalized"
        ),
        "malicious_votes": int(row["malicious_votes"]),
        "benign_votes": int(row["benign_votes"]),
        "finalized_at": int(row["finalized_at"]),
        "updated_at": int(row["updated_at"]),
    }


def get_central_attestations(sample_hash: str, db_path: Path | None = None) -> list[dict[str, Any]]:
    _ensure_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM attestations WHERE sample_hash = ? ORDER BY detector_id",
            (sample_hash.lower(),),
        ).fetchall()
    return [dict(r) for r in rows]


def list_central_samples(db_path: Path | None = None) -> list[dict[str, Any]]:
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


def admin_alter_verdict(
    sample_hash: str, new_verdict: int, db_path: Path | None = None
) -> dict[str, Any]:
    """Simulate a central operator silently changing a served verdict.

    Returns the before/after summaries so the baseline tamper demo can restore.
    """
    if new_verdict not in (0, 1):
        raise ValueError("new_verdict must be 0 or 1")
    before = get_central_summary(sample_hash, db_path)
    if before is None:
        raise KeyError(f"No centralized record for {sample_hash}")
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE samples SET verdict = ?, finalized = 1, updated_at = ? WHERE sample_hash = ?",
            (int(new_verdict), int(time.time()), sample_hash.lower()),
        )
    after = get_central_summary(sample_hash, db_path)
    return {"before": before, "after": after}


def admin_restore_verdict(
    sample_hash: str, verdict: int, finalized: bool = True, db_path: Path | None = None
) -> dict[str, Any]:
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE samples SET verdict = ?, finalized = ?, updated_at = ? WHERE sample_hash = ?",
            (int(verdict), 1 if finalized else 0, int(time.time()), sample_hash.lower()),
        )
    return get_central_summary(sample_hash, db_path)  # type: ignore[return-value]
