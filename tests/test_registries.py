"""SQLite registry mirror and centralized-baseline unit tests (isolated tmp DBs)."""
from __future__ import annotations

import pytest

from app import config, registry_central, registry_onchain, verify


def _att(sample_hash: str, detector_id: str, verdict: int, **overrides):
    row = dict(
        sample_hash=sample_hash,
        row_index=1,
        detector_id=detector_id,
        detector_address="0x" + "11" * 20,
        verdict=verdict,
        confidence_bps=9000,
        model_id=f"{detector_id}-v1",
        evidence_hash="0x" + "22" * 32,
        timestamp=1700000000,
    )
    row.update(overrides)
    return row


def test_onchain_mirror_roundtrip_with_explicit_db_path(tmp_path):
    db = tmp_path / "onchain.sqlite"
    sample = "aa" * 32
    registry_onchain.record_attestation(
        **_att(sample, "lightgbm", 1),
        tx_hash="0x" + "33" * 32,
        block_number=7,
        gas_used=142000,
        latency_seconds=0.011,
        db_path=db,
    )
    registry_onchain.update_summary(
        sample_hash=sample,
        row_index=1,
        finalized=False,
        verdict=None,
        malicious_votes=1,
        benign_votes=0,
        finalized_at=0,
        db_path=db,
    )
    assert db.exists()
    atts = registry_onchain.get_attestations(sample, db_path=db)
    assert len(atts) == 1
    assert atts[0]["detector_id"] == "lightgbm"
    assert atts[0]["gas_used"] == 142000
    summary = registry_onchain.get_summary(sample, db_path=db)
    assert summary is not None
    assert summary["finalized"] is False and summary["verdict"] is None
    assert summary["malicious_votes"] == 1
    assert len(registry_onchain.list_samples(db_path=db)) == 1


def test_onchain_mirror_upsert_and_force_summary(tmp_path):
    db = tmp_path / "onchain2.sqlite"
    sample = "bb" * 32
    registry_onchain.record_attestation(
        **_att(sample, "lightgbm", 1),
        tx_hash="0x" + "33" * 32,
        block_number=1,
        gas_used=1,
        latency_seconds=0.1,
        db_path=db,
    )
    registry_onchain.record_attestation(
        **_att(sample, "lightgbm", 0, confidence_bps=5000),
        tx_hash="0x" + "44" * 32,
        block_number=2,
        gas_used=2,
        latency_seconds=0.2,
        db_path=db,
    )
    atts = registry_onchain.get_attestations(sample, db_path=db)
    assert len(atts) == 1
    assert atts[0]["verdict"] == 0 and atts[0]["block_number"] == 2

    registry_onchain.update_summary(
        sample_hash=sample,
        row_index=1,
        finalized=True,
        verdict=0,
        malicious_votes=0,
        benign_votes=3,
        finalized_at=100,
        db_path=db,
    )
    registry_onchain.force_summary_fields(sample, verdict=1, db_path=db)
    forced = registry_onchain.get_summary(sample, db_path=db)
    assert forced["verdict"] == 1
    assert forced["benign_votes"] == 3  # untouched fields remain
    with pytest.raises(KeyError):
        registry_onchain.force_summary_fields("cc" * 32, verdict=1, db_path=db)


def test_centralized_registry_serves_operator_override_without_error(tmp_path, monkeypatch):
    sample = "dd" * 32
    db = tmp_path / "central.sqlite"
    monkeypatch.setattr(config, "CENTRAL_SQLITE", db)
    monkeypatch.setattr(config, "CENTRAL_DIR", tmp_path)
    try:
        registry_central.record_central_attestation(**_att(sample, "lightgbm", 1), db_path=db)
        registry_central.record_central_attestation(**_att(sample, "extratrees", 1), db_path=db)
        registry_central.record_central_attestation(**_att(sample, "logreg", 0), db_path=db)
        summary = registry_central.finalize_central(sample, 1, db_path=db)
        assert summary["finalized"] is True
        assert summary["verdict"] == 1
        assert (summary["malicious_votes"], summary["benign_votes"]) == (2, 1)

        before = verify.central_baseline_audit(sample)
        assert before is not None and before["inconsistent"] is False
        assert before["implied_verdict"] == 1

        tamper = registry_central.admin_alter_verdict(sample, 0)
        assert tamper["before"]["verdict"] == 1 and tamper["after"]["verdict"] == 0
        # The stored attestation rows were NOT changed by the operator override.
        atts = registry_central.get_central_attestations(sample)
        assert sum(int(a["verdict"]) for a in atts) == 2
        after = verify.central_baseline_audit(sample)
        assert after["served"]["verdict"] == 0
        assert after["implied_verdict"] == 1
        assert after["inconsistent"] is True

        registry_central.admin_restore_verdict(sample, 1, finalized=True)
        restored = verify.central_baseline_audit(sample)
        assert restored["inconsistent"] is False
        assert restored["served"]["verdict"] == 1
    finally:
        registry_central._close_connection(db)


def test_centralized_split_is_unfinalised_until_third_vote_or_override(tmp_path, monkeypatch):
    sample = "ee" * 32
    db = tmp_path / "central2.sqlite"
    monkeypatch.setattr(config, "CENTRAL_SQLITE", db)
    try:
        registry_central.record_central_attestation(**_att(sample, "lightgbm", 1), db_path=db)
        registry_central.record_central_attestation(**_att(sample, "extratrees", 0), db_path=db)
        split = registry_central.finalize_central(sample, 1, db_path=db)
        assert split["finalized"] is False and split["verdict"] is None
        audit = verify.central_baseline_audit(sample)
        assert audit["implied_finalized"] is False
        assert audit["inconsistent"] is False
        # An operator can still write a finalised verdict with no quorum at all.
        registry_central.admin_alter_verdict(sample, 1)
        override = verify.central_baseline_audit(sample)
        assert override["served"]["finalized"] is True
        assert override["served"]["verdict"] == 1
        assert override["inconsistent"] is True
    finally:
        registry_central._close_connection(db)
