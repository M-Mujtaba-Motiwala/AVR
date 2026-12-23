"""End-to-end integration tests against a running local Hardhat node.

These tests reset both registries and deploy a fresh ThreatRegistry. They are
skipped automatically when the node is not reachable. Each tamper test restores
its own changes, so test ordering does not matter after the module fixture.
"""
from __future__ import annotations

import json
import shutil

import pytest

from app import chain, config, registry_central, registry_onchain, service, verify
from conftest import requires_chain


def _snapshot(sample_hash: str) -> dict:
    contract = chain.load_contract()
    verdict = chain.get_verdict(contract, sample_hash)
    atts = chain.read_all_attestations(contract, sample_hash)
    return {"verdict": verdict, "attestations": atts}


@pytest.fixture(scope="module")
def attested():
    fixtures = json.loads(config.DEMO_FIXTURES_PATH.read_text(encoding="utf-8"))
    fx = fixtures["demo"][0]
    row = int(fx["row_index"])
    sample_hash = fx["sample_hash"]

    config.ensure_dirs()
    registry_onchain.reset_onchain_state()
    registry_central.reset_central_state()
    backup = config.OFFCHAIN_DIR / "_tamper_backup"
    if backup.exists():
        shutil.rmtree(backup)

    deployment = chain.deploy_registry()
    onchain = service.attest_sample_onchain(row)
    central = service.attest_sample_central(row)
    yield {
        "fx": fx,
        "row": row,
        "sample_hash": sample_hash,
        "deployment": deployment,
        "onchain": onchain,
        "central": central,
    }


@requires_chain
def test_main_sample_attests_three_votes_and_verifies(attested):
    res = attested["onchain"]
    assert res["mode"] == "onchain"
    verdict = res["verdict"]
    assert verdict["finalized"] is True
    assert verdict["verdict"] == 1
    assert verdict["malicious_votes"] == 3 and verdict["benign_votes"] == 0
    assert verdict["finalized_at"] > 0

    assert len(res["transactions"]) == 3
    assert sum(a["exists"] for a in res["attestations"]) == 3
    for i, tx in enumerate(res["transactions"]):
        assert tx["status"] == 1
        assert tx["gas_used"] > 0
        names = [e["event"] for e in tx["events"]]
        assert names[0] == "AttestationSubmitted"
        if i == 1:
            assert "VerdictFinalized" in names
        if i == 2:
            # Third attestation is stored/emitted but the verdict was already finalised.
            assert "VerdictFinalized" not in names

    ver = verify.verify_sample(attested["sample_hash"], row_index=attested["row"])
    assert ver["ok"] is True, ver["issues"]
    assert ver["issues"] == []
    assert ver["evidence_ok_count"] == 3
    assert ver["n_onchain_attestations"] == 3
    assert ver["chain"]["verdict"] == 1
    assert ver["offchain_summary"]["verdict"] == 1
    assert all(c["passed"] for c in ver["checks"])


@requires_chain
def test_centralized_baseline_matches_detections_and_verdict(attested):
    central = attested["central"]
    assert central["mode"] == "centralized"
    assert central["verdict"]["finalized"] is True
    assert central["verdict"]["verdict"] == 1
    assert len(central["attestations"]) == 3
    assert len(central["evidence"]) == 3
    onchain_hashes = sorted(e["evidence_hash"] for e in attested["onchain"]["evidence"])
    central_hashes = sorted(e["evidence_hash"] for e in central["evidence"])
    # Evidence records have a generated_at timestamp, so compare detector/verdict sets.
    assert [e["detector_id"] for e in central["evidence"]] == ["lightgbm", "extratrees", "logreg"]
    assert len(set(onchain_hashes)) == 3 and len(set(central_hashes)) == 3
    audit = verify.central_baseline_audit(attested["sample_hash"])
    assert audit is not None
    assert audit["served"]["verdict"] == 1
    assert audit["inconsistent"] is False


@requires_chain
def test_unauthorized_attestation_reverts_without_state_change(attested):
    h = attested["sample_hash"]
    before = _snapshot(h)
    probe = service.unauthorized_attest_probe(h)
    assert probe["reverted"] is True
    assert "not detector" in probe["reason"]
    assert _snapshot(h) == before


@requires_chain
def test_duplicate_attestation_reverts_without_state_change(attested):
    h = attested["sample_hash"]
    before = _snapshot(h)
    probe = service.duplicate_attest_probe(attested["row"], 0)
    assert probe["reverted"] is True
    assert "already attested" in probe["reason"]
    assert _snapshot(h) == before


@requires_chain
def test_tampered_evidence_is_detected_then_restored(attested):
    h = attested["sample_hash"]
    row = attested["row"]
    before = _snapshot(h)

    tamper = verify.tamper_evidence(h, "lightgbm")
    assert tamper["before"] != tamper["after"]
    bad = verify.verify_sample(h, row_index=row)
    codes = {i["code"] for i in bad["issues"]}
    assert bad["ok"] is False
    assert "evidence_hash_mismatch" in codes
    assert _snapshot(h) == before  # on-chain state never touched

    restored = verify.restore_sample_tamper(h)
    assert "evidence:lightgbm" in restored["restored"]
    good = verify.verify_sample(h, row_index=row)
    assert good["ok"] is True, good["issues"]
    assert verify.tamper_backup_state(h) == {"evidence": False, "summary": False, "central": False}


@requires_chain
def test_deleted_evidence_is_detected_fail_closed_then_restored(attested):
    h = attested["sample_hash"]
    row = attested["row"]
    before = _snapshot(h)

    delete = verify.tamper_delete_evidence(h, "extratrees")
    assert not (config.EVIDENCE_DIR / h / "extratrees.json").exists()
    bad = verify.verify_sample(h, row_index=row)
    codes = {i["code"] for i in bad["issues"]}
    assert bad["ok"] is False
    assert "missing_evidence" in codes
    assert _snapshot(h) == before

    restored = verify.restore_sample_tamper(h)
    assert "evidence:extratrees" in restored["restored"]
    good = verify.verify_sample(h, row_index=row)
    assert good["ok"] is True, good["issues"]
    assert (config.EVIDENCE_DIR / h / "extratrees.json").exists()


@requires_chain
def test_tampered_offchain_summary_is_detected_then_restored(attested):
    h = attested["sample_hash"]
    row = attested["row"]
    before = _snapshot(h)

    tamper = verify.tamper_summary(h)
    assert tamper["before"] == 1 and tamper["after"]["verdict"] == 0
    bad = verify.verify_sample(h, row_index=row)
    codes = {i["code"] for i in bad["issues"]}
    assert bad["ok"] is False
    assert "offchain_summary_mismatch" in codes
    assert _snapshot(h) == before

    restored = verify.restore_sample_tamper(h)
    assert "summary" in restored["restored"]
    good = verify.verify_sample(h, row_index=row)
    assert good["ok"] is True, good["issues"]


@requires_chain
def test_central_verdict_tamper_is_served_but_inconsistent_then_restored(attested):
    h = attested["sample_hash"]
    before = verify.central_baseline_audit(h)
    assert before is not None and before["inconsistent"] is False

    tamper = verify.tamper_central_verdict(h)
    assert tamper["before"]["verdict"] == 1 and tamper["after"]["verdict"] == 0
    after = verify.central_baseline_audit(h)
    assert after is not None
    assert after["served"]["verdict"] == 0
    assert after["implied_verdict"] == 1  # its own attestation rows still imply malicious
    assert after["inconsistent"] is True
    # The centralized baseline has no verifier that rejects the altered value;
    # only our external comparison exposes the contradiction.
    assert registry_central.get_central_attestations(h)
    assert sum(int(a["verdict"]) for a in registry_central.get_central_attestations(h)) == 3

    restored = verify.restore_sample_tamper(h)
    assert "central_summary" in restored["restored"]
    final = verify.central_baseline_audit(h)
    assert final is not None and final["inconsistent"] is False
    assert final["served"]["verdict"] == 1


@requires_chain
def test_rogue_detector_is_outvoted_by_two_honest_detectors(attested, fixtures):
    """T6 via live service paths: one detector lies, the other two finalise benign."""
    from app import evidence

    fx = fixtures["security"]["rogue_honest_benign"]
    row, h = int(fx["row_index"]), fx["sample_hash"]
    w3 = chain._w3()
    contract = chain.load_contract(w3)
    deployment = config.load_deployment()

    # Rogue detector 0 fabricates a malicious evidence file and claim.
    lie_record = evidence.build_evidence_record(
        sample_hash=h,
        row_index=row,
        detector_id="lightgbm",
        model_id="lightgbm-v1",
        p_malicious_bps=9900,
        threshold_bps=4300,
        verdict=1,
        confidence_bps=9900,
        generated_at=1700000000,
    )
    _, _, lie_hash = evidence.write_evidence(lie_record, root=config.EVIDENCE_DIR)
    tx0 = chain.attest_onchain(
        contract=contract,
        from_address=deployment["detectors"][0]["address"],
        sample_hash=h,
        verdict=1,
        confidence_bps=9900,
        model_id="lightgbm-v1",
        evidence_hash=lie_hash,
        client=w3,
    )
    assert tx0["events"][0]["event"] == "AttestationSubmitted"
    v1 = chain.get_verdict(contract, h)
    assert v1["finalized"] is False
    assert (v1["malicious_votes"], v1["benign_votes"]) == (1, 0)

    # Honest detector 1 writes real evidence and attests benign -> 1-1, unfinalised.
    analysis = service.analyze_sample(row)
    honest = [service.prepare_evidence(analysis, d, root=config.EVIDENCE_DIR) for d in analysis["detections"][1:]]
    for idx, ev, det in ((1, honest[0], analysis["detections"][1]), (2, honest[1], analysis["detections"][2])):
        assert det["verdict"] == 0
        chain.attest_onchain(
            contract=contract,
            from_address=deployment["detectors"][idx]["address"],
            sample_hash=h,
            verdict=0,
            confidence_bps=det["confidence_bps"],
            model_id=det["model_id"],
            evidence_hash=ev["evidence_hash"],
            client=w3,
        )
        v = chain.get_verdict(contract, h)
        if idx == 1:
            assert v["finalized"] is False
            assert (v["malicious_votes"], v["benign_votes"]) == (1, 1)
        else:
            assert v["finalized"] is True
            assert v["verdict"] == 0
            assert (v["malicious_votes"], v["benign_votes"]) == (1, 2)

    atts = chain.read_all_attestations(contract, h)
    assert all(a["exists"] for a in atts)
    assert atts[0]["verdict"] == 1  # dissent preserved for audit
    # Each on-chain evidenceHash still matches the exact off-chain bytes: the
    # verifier can prove what each detector claimed, not whether it was honest.
    for att in atts:
        read = evidence.read_evidence(h, att["detector_id"], root=config.EVIDENCE_DIR)
        assert read is not None
        assert read[2] == att["evidence_hash"]
