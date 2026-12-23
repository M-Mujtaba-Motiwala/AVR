"""Evidence-anchored verifier and tamper helpers for demos/tests.

Fail-closed: missing evidence, edited evidence, a mismatching off-chain summary,
or an inconsistent off-chain index all make verification fail.
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

from . import config, evidence, registry_central, registry_onchain
from . import chain as chain_client


def _backup_dir() -> Path:
    return config.OFFCHAIN_DIR / "_tamper_backup"


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _check(checks: list[dict[str, Any]], check_id: str, label: str, passed: bool, detail: str = "") -> bool:
    checks.append({"id": check_id, "label": label, "passed": bool(passed), "detail": detail})
    return bool(passed)


def verify_sample(
    sample_hash: str,
    *,
    row_index: int | None = None,
    client: Any | None = None,
) -> dict[str, Any]:
    """Verify one sample against the on-chain registry and off-chain artifacts."""
    sample_hash = sample_hash.lower()
    checks: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []
    result: dict[str, Any] = {
        "sample_hash": sample_hash,
        "row_index": row_index,
        "ok": False,
        "checks": checks,
        "issues": issues,
        "verified_at": int(time.time()),
        "chain": None,
        "offchain_summary": None,
        "attestations": [],
    }

    def issue(code: str, detail: str) -> None:
        issues.append({"code": code, "detail": detail})

    try:
        contract = chain_client.load_contract(client)
    except Exception as exc:  # deployment missing, node down, no bytecode
        _check(checks, "chain_available", "Local chain and contract reachable", False, str(exc))
        issue("chain_unavailable", str(exc))
        return result
    _check(checks, "chain_available", "Local chain and contract reachable", True)

    try:
        deployment = config.load_deployment()
        chain_verdict = chain_client.get_verdict(contract, sample_hash)
        chain_atts = chain_client.read_all_attestations(contract, sample_hash)
    except Exception as exc:
        _check(checks, "chain_read", "On-chain state readable", False, str(exc))
        issue("chain_read_failed", str(exc))
        return result

    result["chain"] = chain_verdict
    onchain_atts = [a for a in chain_atts if a["exists"]]
    result["attestations"] = onchain_atts

    # --- Contract tally/finalisation invariant ------------------------------
    mal = sum(1 for a in onchain_atts if int(a["verdict"]) == 1)
    ben = sum(1 for a in onchain_atts if int(a["verdict"]) == 0)
    expected_finalized = mal >= config.QUORUM or ben >= config.QUORUM
    expected_verdict = 1 if mal >= config.QUORUM else 0 if ben >= config.QUORUM else None
    tally_ok = (
        mal == chain_verdict["malicious_votes"]
        and ben == chain_verdict["benign_votes"]
        and chain_verdict["finalized"] == expected_finalized
        and (chain_verdict["verdict"] == expected_verdict)
    )
    if not tally_ok:
        issue(
            "quorum_rule_mismatch",
            f"Chain verdict/tallies ({chain_verdict}) do not match stored attestations mal={mal}, ben={ben}.",
        )
    _check(
        checks,
        "quorum_rule",
        "On-chain tallies and finalisation obey 2-of-3 quorum",
        tally_ok,
        f"malicious={mal}, benign={ben}, finalized={chain_verdict['finalized']}",
    )

    # --- Evidence files vs on-chain commitments -----------------------------
    expected_files = {f"{a['detector_id']}.json" for a in onchain_atts}
    attested_ids = {a["detector_id"] for a in onchain_atts}
    evidence_ok_count = 0
    for att in onchain_atts:
        did = att["detector_id"]
        label = f"{att['display_name']} ({did})"
        path = evidence.evidence_path(sample_hash, did, root=config.EVIDENCE_DIR)
        if not path.exists():
            _check(checks, f"evidence_present:{did}", f"{label}: evidence file present", False, str(path))
            issue("missing_evidence", f"Evidence file missing for {did}: {path}")
            continue

        raw = path.read_bytes()
        actual_hash = evidence.keccak256_hex(raw)
        hash_ok = actual_hash.lower() == str(att["evidence_hash"]).lower()
        if not hash_ok:
            issue(
                "evidence_hash_mismatch",
                f"{did}: file keccak256 {actual_hash} != on-chain evidenceHash {att['evidence_hash']}",
            )
        _check(
            checks,
            f"evidence_hash:{did}",
            f"{label}: evidence hash matches on-chain anchor",
            hash_ok,
            actual_hash,
        )

        record: dict[str, Any] | None = None
        canonical_ok = False
        fields_ok = False
        detail = ""
        try:
            record = json.loads(raw.decode("utf-8"))
            canonical_ok = evidence.canonical_json_bytes(record) == raw
            if not canonical_ok:
                detail = "File bytes are not canonical JSON."
                issue("non_canonical_evidence", f"{did}: evidence file is not canonical JSON bytes.")
            field_problems: list[str] = []
            if str(record.get("sample_sha256", "")).lower() != sample_hash:
                field_problems.append("sample_sha256")
            if record.get("detector_id") != did:
                field_problems.append("detector_id")
            if int(record.get("verdict", -1)) != int(att["verdict"]):
                field_problems.append("verdict")
            if int(record.get("confidence_bps", -1)) != int(att["confidence_bps"]):
                field_problems.append("confidence_bps")
            record_model = str(record.get("model_id", ""))
            record_model_hash = "0x" + config.model_id_bytes32(record_model).hex()
            if record_model_hash.lower() != str(att["model_id"]).lower():
                field_problems.append("model_id")
            fields_ok = len(field_problems) == 0
            if not fields_ok:
                detail = "Mismatched fields: " + ", ".join(field_problems)
                issue("evidence_field_mismatch", f"{did}: {detail}")
        except Exception as exc:
            detail = f"Unreadable evidence JSON: {exc}"
            issue("evidence_unreadable", f"{did}: {detail}")

        _check(
            checks,
            f"evidence_fields:{did}",
            f"{label}: evidence fields and canonical form match chain",
            canonical_ok and fields_ok,
            detail or "canonical JSON; fields match",
        )
        if hash_ok and canonical_ok and fields_ok:
            evidence_ok_count += 1

    # Evidence files present for detectors that never attested, or unknown files.
    sample_dir = config.EVIDENCE_DIR / sample_hash
    if sample_dir.exists():
        for child in sorted(sample_dir.glob("*.json")):
            if child.name not in expected_files:
                issue("unexpected_evidence", f"Unexpected evidence file not anchored on-chain: {child.name}")
        for att_det in config.DETECTORS:
            did = att_det["detector_id"]
            if did not in attested_ids:
                p = evidence.evidence_path(sample_hash, did, root=config.EVIDENCE_DIR)
                if p.exists():
                    issue(
                        "unattested_evidence",
                        f"Evidence exists for {did} but that detector has no on-chain attestation.",
                    )

    # --- Off-chain summary vs chain -----------------------------------------
    off_summary = registry_onchain.get_summary(sample_hash)
    result["offchain_summary"] = off_summary
    if off_summary is None:
        _check(checks, "offchain_summary", "Off-chain summary exists", False, "No summary row")
        issue("missing_offchain_summary", "No off-chain summary row exists for this sample.")
    else:
        summary_problems: list[str] = []
        if bool(off_summary["finalized"]) != bool(chain_verdict["finalized"]):
            summary_problems.append("finalized")
        if off_summary["verdict"] != chain_verdict["verdict"]:
            summary_problems.append("verdict")
        if int(off_summary["malicious_votes"]) != int(chain_verdict["malicious_votes"]):
            summary_problems.append("malicious_votes")
        if int(off_summary["benign_votes"]) != int(chain_verdict["benign_votes"]):
            summary_problems.append("benign_votes")
        if int(off_summary["finalized_at"]) != int(chain_verdict["finalized_at"]):
            summary_problems.append("finalized_at")
        summary_ok = len(summary_problems) == 0
        if not summary_ok:
            issue(
                "offchain_summary_mismatch",
                "Off-chain summary differs from chain on: " + ", ".join(summary_problems),
            )
        _check(
            checks,
            "offchain_summary",
            "Off-chain summary matches on-chain verdict and tallies",
            summary_ok,
            ", ".join(summary_problems) if summary_problems else "matches chain",
        )

    # --- Off-chain attestation index vs chain -------------------------------
    indexed = {row["detector_id"]: row for row in registry_onchain.get_attestations(sample_hash)}
    index_problems: list[str] = []
    for att in onchain_atts:
        did = att["detector_id"]
        row = indexed.get(did)
        if row is None:
            index_problems.append(f"{did}: missing index row")
            continue
        if (
            str(row["evidence_hash"]).lower() != str(att["evidence_hash"]).lower()
            or int(row["verdict"]) != int(att["verdict"])
            or int(row["confidence_bps"]) != int(att["confidence_bps"])
            or row["model_id"] != att["model_id_name"]
        ):
            index_problems.append(f"{did}: index fields differ")
    for did in indexed:
        if did not in attested_ids:
            index_problems.append(f"{did}: indexed but not attested on-chain")
    index_ok = len(index_problems) == 0
    if not index_ok:
        issue("offchain_index_mismatch", "; ".join(index_problems))
    _check(
        checks,
        "offchain_index",
        "Off-chain attestation index matches chain",
        index_ok,
        "; ".join(index_problems) if index_problems else "all indexed rows match",
    )

    result["ok"] = len(issues) == 0
    result["evidence_ok_count"] = evidence_ok_count
    result["n_onchain_attestations"] = len(onchain_atts)
    return result


# ---------------------------------------------------------------------------
# Tamper / restore helpers (used by UI and scripts)
# ---------------------------------------------------------------------------
def _evidence_backup_path(sample_hash: str, detector_id: str) -> Path:
    return _backup_dir() / "evidence" / f"{sample_hash.lower()}__{detector_id}.json"


def _summary_backup_path(sample_hash: str) -> Path:
    return _backup_dir() / "summary" / f"{sample_hash.lower()}__summary.json"


def _central_backup_path(sample_hash: str) -> Path:
    return _backup_dir() / "central" / f"{sample_hash.lower()}__central.json"


def tamper_evidence(sample_hash: str, detector_id: str) -> dict[str, Any]:
    """Edit the canonical evidence file without touching the chain.

    Changes a non-committed precision field (p_malicious_bps) so the file hash
    and field consistency both break. The original bytes are backed up first.
    """
    sample_hash = sample_hash.lower()
    path = evidence.evidence_path(sample_hash, detector_id, root=config.EVIDENCE_DIR)
    if not path.exists():
        raise FileNotFoundError(f"No evidence file to tamper with: {path}")
    backup = _evidence_backup_path(sample_hash, detector_id)
    backup.parent.mkdir(parents=True, exist_ok=True)
    if not backup.exists():
        shutil.copy2(path, backup)
    record = json.loads(path.read_text(encoding="utf-8"))
    original_bps = int(record["p_malicious_bps"])
    record["p_malicious_bps"] = (original_bps + 137) % 10001
    path.write_bytes(evidence.canonical_json_bytes(record))
    return {
        "tampered_file": str(path),
        "field": "p_malicious_bps",
        "before": original_bps,
        "after": record["p_malicious_bps"],
    }


def tamper_delete_evidence(sample_hash: str, detector_id: str) -> dict[str, Any]:
    """Delete an evidence file (backed up first) to demonstrate fail-closed verification."""
    sample_hash = sample_hash.lower()
    path = evidence.evidence_path(sample_hash, detector_id, root=config.EVIDENCE_DIR)
    if not path.exists():
        raise FileNotFoundError(f"No evidence file to delete: {path}")
    backup = _evidence_backup_path(sample_hash, detector_id)
    backup.parent.mkdir(parents=True, exist_ok=True)
    if not backup.exists():
        shutil.copy2(path, backup)
    path.unlink()
    return {"deleted_file": str(path), "detector_id": detector_id}


def tamper_summary(sample_hash: str) -> dict[str, Any]:
    """Silently flip the off-chain summary verdict (chain is untouched)."""
    sample_hash = sample_hash.lower()
    current = registry_onchain.get_summary(sample_hash)
    if current is None:
        raise KeyError(f"No off-chain summary to tamper with for {sample_hash}")
    backup = _summary_backup_path(sample_hash)
    backup.parent.mkdir(parents=True, exist_ok=True)
    if not backup.exists():
        backup.write_text(json.dumps(current, indent=2), encoding="utf-8")
    if current["finalized"] and current["verdict"] in (0, 1):
        new_verdict = 1 - int(current["verdict"])
    else:
        new_verdict = 1
    registry_onchain.force_summary_fields(sample_hash, verdict=new_verdict)
    return {
        "before": current["verdict"],
        "after": registry_onchain.get_summary(sample_hash),
    }


def tamper_central_verdict(sample_hash: str) -> dict[str, Any]:
    """Silently change the centralized baseline's served verdict."""
    sample_hash = sample_hash.lower()
    current = registry_central.get_central_summary(sample_hash)
    if current is None:
        raise KeyError(f"No centralized record to tamper with for {sample_hash}")
    backup = _central_backup_path(sample_hash)
    backup.parent.mkdir(parents=True, exist_ok=True)
    if not backup.exists():
        backup.write_text(json.dumps(current, indent=2), encoding="utf-8")
    new_verdict = 1 - int(current["verdict"]) if current["finalized"] and current["verdict"] in (0, 1) else 1
    result = registry_central.admin_alter_verdict(sample_hash, new_verdict)
    return result


def restore_sample_tamper(sample_hash: str) -> dict[str, Any]:
    """Restore all evidence files and summaries for a sample from backups."""
    sample_hash = sample_hash.lower()
    restored: list[str] = []
    ev_dir = _backup_dir() / "evidence"
    if ev_dir.exists():
        for backup in ev_dir.glob(f"{sample_hash}__*.json"):
            detector_id = backup.name.split("__", 1)[1].rsplit(".json", 1)[0]
            target = evidence.evidence_path(sample_hash, detector_id, root=config.EVIDENCE_DIR)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup, target)
            backup.unlink()
            restored.append(f"evidence:{detector_id}")

    summary_backup = _summary_backup_path(sample_hash)
    if summary_backup.exists():
        original = json.loads(summary_backup.read_text(encoding="utf-8"))
        registry_onchain.update_summary(
            sample_hash=sample_hash,
            row_index=original.get("row_index"),
            finalized=bool(original["finalized"]),
            verdict=original["verdict"],
            malicious_votes=int(original["malicious_votes"]),
            benign_votes=int(original["benign_votes"]),
            finalized_at=int(original["finalized_at"]),
        )
        summary_backup.unlink()
        restored.append("summary")

    central_backup = _central_backup_path(sample_hash)
    if central_backup.exists():
        original = json.loads(central_backup.read_text(encoding="utf-8"))
        registry_central.admin_restore_verdict(
            sample_hash,
            int(original["verdict"]) if original["finalized"] and original["verdict"] is not None else 0,
            finalized=bool(original["finalized"]),
        )
        if not original["finalized"] or original["verdict"] is None:
            registry_central.admin_restore_verdict(sample_hash, 0, finalized=False)
        central_backup.unlink()
        restored.append("central_summary")
    return {"restored": restored}


def tamper_backup_state(sample_hash: str) -> dict[str, bool]:
    sample_hash = sample_hash.lower()
    ev_dir = _backup_dir() / "evidence"
    return {
        "evidence": bool(list(ev_dir.glob(f"{sample_hash}__*.json"))) if ev_dir.exists() else False,
        "summary": _summary_backup_path(sample_hash).exists(),
        "central": _central_backup_path(sample_hash).exists(),
    }


def central_baseline_audit(sample_hash: str) -> dict[str, Any] | None:
    """Show what the centralized baseline serves and what its own rows imply."""
    sample_hash = sample_hash.lower()
    summary = registry_central.get_central_summary(sample_hash)
    if summary is None:
        return None
    atts = registry_central.get_central_attestations(sample_hash)
    mal = sum(1 for a in atts if int(a["verdict"]) == 1)
    ben = sum(1 for a in atts if int(a["verdict"]) == 0)
    implied_finalized = mal >= config.QUORUM or ben >= config.QUORUM
    implied_verdict = 1 if mal >= config.QUORUM else 0 if ben >= config.QUORUM else None
    inconsistent = bool(summary["finalized"]) != implied_finalized or (
        implied_finalized and summary["verdict"] != implied_verdict
    )
    return {
        "served": summary,
        "attestation_votes": {"malicious": mal, "benign": ben},
        "implied_verdict": implied_verdict,
        "implied_finalized": implied_finalized,
        "inconsistent": inconsistent,
        "note": (
            "The baseline serves whatever is in its mutable summary table. "
            "It has no independent anchor to detect this change."
        ),
    }
