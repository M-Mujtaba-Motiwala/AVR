"""Scripted tamper-evidence and security checks T1-T7 for the AVR prototype.

Runs against a fresh local Hardhat deployment and writes:
  experiments/results/security_checks.json
  experiments/results/security_checks.md

Running this script resets both registries and deploys a fresh contract.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import (  # noqa: E402
    chain,
    config,
    data,
    evidence,
    registry_central,
    registry_onchain,
    service,
    verify,
)
from app.chain import ChainError  # noqa: E402


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def state_snapshot(contract: Any, sample_hash: str) -> dict[str, Any]:
    verdict = chain.get_verdict(contract, sample_hash)
    atts = chain.read_all_attestations(contract, sample_hash)
    compact_atts = [
        {
            "detector_id": a["detector_id"],
            "exists": a["exists"],
            "verdict": a["verdict"],
            "confidence_bps": a["confidence_bps"],
            "model_id": a["model_id"],
            "evidence_hash": a["evidence_hash"],
            "timestamp": a["timestamp"],
        }
        for a in atts
    ]
    return {"verdict": verdict, "attestations": compact_atts}


def submit_custom(
    *,
    contract: Any,
    w3: Any,
    deployment: dict[str, Any],
    sample_hash: str,
    row_index: int,
    detector_index: int,
    verdict: int,
    confidence_bps: int,
    model_id: str,
    evidence_hash: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Submit one attestation via the normal client path and mirror it off-chain."""
    det_cfg = deployment["detectors"][detector_index]
    tx = chain.attest_onchain(
        contract=contract,
        from_address=det_cfg["address"],
        sample_hash=sample_hash,
        verdict=verdict,
        confidence_bps=confidence_bps,
        model_id=model_id,
        evidence_hash=evidence_hash,
        client=w3,
    )
    registry_onchain.record_attestation(
        sample_hash=sample_hash,
        row_index=row_index,
        detector_id=det_cfg["detector_id"],
        detector_address=det_cfg["address"],
        verdict=verdict,
        confidence_bps=confidence_bps,
        model_id=model_id,
        evidence_hash=evidence_hash,
        tx_hash=tx["tx_hash"],
        block_number=tx["block_number"],
        gas_used=tx["gas_used"],
        latency_seconds=tx["latency_seconds"],
        timestamp=service._event_timestamp(tx),
    )
    cv = chain.get_verdict(contract, sample_hash)
    registry_onchain.update_summary(
        sample_hash=sample_hash,
        row_index=row_index,
        finalized=cv["finalized"],
        verdict=cv["verdict"],
        malicious_votes=cv["malicious_votes"],
        benign_votes=cv["benign_votes"],
        finalized_at=cv["finalized_at"],
    )
    return tx, cv


def main() -> None:
    config.ensure_dirs()
    fixtures = json.loads(config.DEMO_FIXTURES_PATH.read_text(encoding="utf-8"))
    main_fx = fixtures["demo"][0]
    rogue_fx = fixtures["security"]["rogue_honest_benign"]
    split_fx = fixtures["security"]["split_third_offline"]

    # Fresh chain + registries.
    registry_onchain.reset_onchain_state()
    registry_central.reset_central_state()
    backup_dir = config.OFFCHAIN_DIR / "_tamper_backup"
    if backup_dir.exists():
        shutil.rmtree(backup_dir)
    deployment = chain.deploy_registry()
    contract = chain.load_contract()
    w3 = chain._w3()
    checks: list[dict[str, Any]] = []

    def add_check(item: dict[str, Any]) -> None:
        checks.append(item)
        status = "PASS" if item["passed"] else "FAIL"
        log(f"{item['id']} {item['name']}: {status}")

    # ------------------------------------------------------------------ setup
    main_row = int(main_fx["row_index"])
    main_hash = main_fx["sample_hash"]
    log(f"Attesting main demo sample row={main_row} ({main_fx['true_label_name']}, family={main_fx['family']})")
    onchain_result = service.attest_sample_onchain(main_row)
    central_result = service.attest_sample_central(main_row)
    initial_verification = verify.verify_sample(main_hash, row_index=main_row)
    if not initial_verification["ok"]:
        raise SystemExit(f"Initial verification failed: {initial_verification['issues']}")
    main_verdict = onchain_result["verdict"]
    log(
        f"Main sample finalized={main_verdict['finalized']} verdict={main_verdict['verdict_label']} "
        f"votes={main_verdict['malicious_votes']} malicious / {main_verdict['benign_votes']} benign"
    )

    # ------------------------------------------------------------------ T1
    before = state_snapshot(contract, main_hash)
    probe = service.unauthorized_attest_probe(main_hash, client=w3)
    after = state_snapshot(contract, main_hash)
    t1_passed = bool(probe["reverted"] and before == after and "not detector" in probe["reason"])
    add_check(
        {
            "id": "T1",
            "name": "Unregistered account calls attest",
            "expected": "Transaction reverts; on-chain state unchanged.",
            "reverted": bool(probe["reverted"]),
            "revert_reason": probe["reason"],
            "state_unchanged": before == after,
            "passed": t1_passed,
        }
    )

    # ------------------------------------------------------------------ T2
    before = state_snapshot(contract, main_hash)
    try:
        chain.attest_onchain(
            contract=contract,
            from_address=deployment["detectors"][0]["address"],
            sample_hash=main_hash,
            verdict=1 - int(main_verdict["verdict"]),
            confidence_bps=1,
            model_id="lightgbm-v1",
            evidence_hash="0x" + "22" * 32,
            client=w3,
        )
        duplicate = {"reverted": False, "reason": "UNEXPECTED: duplicate attestation succeeded"}
    except ChainError as exc:
        duplicate = {"reverted": True, "reason": str(exc)}
    after = state_snapshot(contract, main_hash)
    t2_passed = bool(duplicate["reverted"] and before == after and "already attested" in duplicate["reason"])
    add_check(
        {
            "id": "T2",
            "name": "Registered detector attests twice for the same sample",
            "expected": "Second transaction reverts; stored attestation and verdict unchanged.",
            "reverted": bool(duplicate["reverted"]),
            "revert_reason": duplicate["reason"],
            "state_unchanged": before == after,
            "passed": t2_passed,
        }
    )

    # ------------------------------------------------------------------ T3
    before = state_snapshot(contract, main_hash)
    tamper = verify.tamper_evidence(main_hash, "lightgbm")
    v3 = verify.verify_sample(main_hash, row_index=main_row)
    after = state_snapshot(contract, main_hash)
    codes3 = [i["code"] for i in v3["issues"]]
    restored3 = verify.restore_sample_tamper(main_hash)
    v3_restored = verify.verify_sample(main_hash, row_index=main_row)
    t3_passed = bool(
        (not v3["ok"])
        and "evidence_hash_mismatch" in codes3
        and before == after
        and v3_restored["ok"]
    )
    add_check(
        {
            "id": "T3",
            "name": "Edit stored evidence JSON after on-chain attestation",
            "expected": "On-chain verdict unchanged; verifier recomputes keccak256 and flags mismatch.",
            "tamper": tamper,
            "verification_ok_after_tamper": v3["ok"],
            "issue_codes": codes3,
            "chain_state_unchanged": before == after,
            "chain_verdict_still": before["verdict"],
            "restored": restored3["restored"],
            "verification_ok_after_restore": v3_restored["ok"],
            "passed": t3_passed,
        }
    )

    # ------------------------------------------------------------------ T4
    before = state_snapshot(contract, main_hash)
    summary_tamper = verify.tamper_summary(main_hash)
    v4 = verify.verify_sample(main_hash, row_index=main_row)
    after = state_snapshot(contract, main_hash)
    codes4 = [i["code"] for i in v4["issues"]]
    restored4 = verify.restore_sample_tamper(main_hash)
    v4_restored = verify.verify_sample(main_hash, row_index=main_row)
    # Centralized baseline: same tamper is served silently.
    central_before = verify.central_baseline_audit(main_hash)
    central_tamper = verify.tamper_central_verdict(main_hash)
    central_after = verify.central_baseline_audit(main_hash)
    central_restore = verify.restore_sample_tamper(main_hash)
    central_restored = verify.central_baseline_audit(main_hash)
    t4_passed = bool(
        (not v4["ok"])
        and "offchain_summary_mismatch" in codes4
        and before == after
        and v4_restored["ok"]
        and central_before is not None
        and central_after is not None
        and central_after["inconsistent"]
        and central_after["served"]["verdict"] != central_before["served"]["verdict"]
    )
    add_check(
        {
            "id": "T4",
            "name": "Edit off-chain summary verdict",
            "expected": (
                "On-chain record unchanged; AVR verifier flags off-chain summary mismatch. "
                "The centralized baseline serves its altered summary without detection."
            ),
            "tamper": {
                "before_verdict": summary_tamper["before"],
                "after_verdict": summary_tamper["after"]["verdict"],
            },
            "verification_ok_after_tamper": v4["ok"],
            "issue_codes": codes4,
            "chain_state_unchanged": before == after,
            "restored": restored4["restored"],
            "verification_ok_after_restore": v4_restored["ok"],
            "centralized_baseline": {
                "served_before": central_before["served"]["verdict"] if central_before else None,
                "served_after_tamper": central_after["served"]["verdict"] if central_after else None,
                "implied_by_its_own_attestation_rows": central_after["implied_verdict"] if central_after else None,
                "inconsistent": central_after["inconsistent"] if central_after else None,
                "detected_by_baseline": False,
                "restored_audit": central_restored,
                "tamper_detail": central_tamper,
            },
            "passed": t4_passed,
        }
    )

    # ------------------------------------------------------------------ T5
    victim_det = "extratrees"
    victim_path = evidence.evidence_path(main_hash, victim_det, root=config.EVIDENCE_DIR)
    original_bytes = victim_path.read_bytes()
    victim_path.unlink()
    v5 = verify.verify_sample(main_hash, row_index=main_row)
    codes5 = [i["code"] for i in v5["issues"]]
    victim_path.write_bytes(original_bytes)
    v5_restored = verify.verify_sample(main_hash, row_index=main_row)
    t5_passed = bool(
        (not v5["ok"])
        and "missing_evidence" in codes5
        and v5_restored["ok"]
    )
    add_check(
        {
            "id": "T5",
            "name": "Delete an off-chain evidence file",
            "expected": "Verifier fails closed and reports missing evidence; on-chain verdict is unchanged.",
            "deleted_file": str(victim_path),
            "verification_ok_after_delete": v5["ok"],
            "issue_codes": codes5,
            "chain_verdict_still": chain.get_verdict(contract, main_hash),
            "verification_ok_after_restore": v5_restored["ok"],
            "passed": t5_passed,
        }
    )

    # ------------------------------------------------------------------ T6
    # One detector (lightgbm slot) lies 'malicious'; the other two honestly say benign.
    rogue_row = int(rogue_fx["row_index"])
    rogue_hash = rogue_fx["sample_hash"]
    rogue = service.analyze_sample(rogue_row)
    rogue_dets = rogue["detections"]
    # Honest detectors 1 and 2 write their real evidence; detector 0's fabricated
    # evidence file is written separately below (so do not prepare its real one).
    honest_1 = service.prepare_evidence(rogue, rogue_dets[1], root=config.EVIDENCE_DIR)
    honest_2 = service.prepare_evidence(rogue, rogue_dets[2], root=config.EVIDENCE_DIR)
    # The rogue detector fabricates a malicious claim and a matching evidence file.
    lie_record = evidence.build_evidence_record(
        sample_hash=rogue_hash,
        row_index=rogue_row,
        detector_id="lightgbm",
        model_id="lightgbm-v1",
        p_malicious_bps=9900,
        threshold_bps=rogue_dets[0]["threshold_bps"],
        verdict=1,
        confidence_bps=9900,
        generated_at=int(time.time()),
    )
    _, _, lie_hash = evidence.write_evidence(lie_record, root=config.EVIDENCE_DIR)

    tx_rogue, cv_after_rogue = submit_custom(
        contract=contract,
        w3=w3,
        deployment=deployment,
        sample_hash=rogue_hash,
        row_index=rogue_row,
        detector_index=0,
        verdict=1,
        confidence_bps=9900,
        model_id="lightgbm-v1",
        evidence_hash=lie_hash,
    )
    tx_honest_1, cv_after_honest_1 = submit_custom(
        contract=contract,
        w3=w3,
        deployment=deployment,
        sample_hash=rogue_hash,
        row_index=rogue_row,
        detector_index=1,
        verdict=honest_1["verdict"],
        confidence_bps=honest_1["confidence_bps"],
        model_id=honest_1["model_id"],
        evidence_hash=honest_1["evidence_hash"],
    )
    tx_honest_2, cv_after_honest_2 = submit_custom(
        contract=contract,
        w3=w3,
        deployment=deployment,
        sample_hash=rogue_hash,
        row_index=rogue_row,
        detector_index=2,
        verdict=honest_2["verdict"],
        confidence_bps=honest_2["confidence_bps"],
        model_id=honest_2["model_id"],
        evidence_hash=honest_2["evidence_hash"],
    )
    rogue_verify = verify.verify_sample(rogue_hash, row_index=rogue_row)
    rogue_atts = chain.read_all_attestations(contract, rogue_hash)
    rogue_all_attested = all(a["exists"] for a in rogue_atts)
    t6_passed = bool(
        cv_after_rogue["finalized"] is False
        and cv_after_honest_1["finalized"] is False
        and cv_after_honest_1["malicious_votes"] == 1
        and cv_after_honest_1["benign_votes"] == 1
        and cv_after_honest_2["finalized"] is True
        and cv_after_honest_2["verdict"] == 0
        and cv_after_honest_2["malicious_votes"] == 1
        and cv_after_honest_2["benign_votes"] == 2
        and rogue_all_attested
        and rogue_verify["ok"]
    )
    add_check(
        {
            "id": "T6",
            "name": "One detector lies; the other two are honest",
            "expected": (
                "No verdict after lying + one honest vote (1-1); the second honest vote finalises "
                "the benign 2-of-1 majority; the rogue claim remains on-chain for audit."
            ),
            "sample": {"row_index": rogue_row, "sample_hash": rogue_hash, "true_label": rogue_fx["true_label_name"]},
            "sequence": [
                {
                    "step": "rogue lightgbm attests malicious",
                    "tx_hash": tx_rogue["tx_hash"],
                    "verdict_state": cv_after_rogue,
                },
                {
                    "step": "honest extratrees attests benign",
                    "tx_hash": tx_honest_1["tx_hash"],
                    "verdict_state": cv_after_honest_1,
                },
                {
                    "step": "honest logreg attests benign",
                    "tx_hash": tx_honest_2["tx_hash"],
                    "verdict_state": cv_after_honest_2,
                },
            ],
            "all_three_attestations_recorded": rogue_all_attested,
            "final_verdict": cv_after_honest_2,
            "dishonest_detector": "lightgbm",
            "dishonest_claim_evidence": lie_record,
            "verification_ok": rogue_verify["ok"],
            "note": (
                "The verifier confirms that each on-chain claim matches its committed evidence; "
                "it does not (and cannot) prove a detector's honesty. Safety here relies on 2 of 3 "
                "detectors being honest, which is the stated trust assumption."
            ),
            "passed": t6_passed,
        }
    )

    # ------------------------------------------------------------------ T7
    # Third detector offline; the first two honestly disagree 1-1.
    split_row = int(split_fx["row_index"])
    split_hash = split_fx["sample_hash"]
    split_analysis = service.analyze_sample(split_row)
    split_dets = split_analysis["detections"]
    split_ev0 = service.prepare_evidence(split_analysis, split_dets[0], root=config.EVIDENCE_DIR)
    split_ev1 = service.prepare_evidence(split_analysis, split_dets[1], root=config.EVIDENCE_DIR)
    tx_s0, cv_s0 = submit_custom(
        contract=contract,
        w3=w3,
        deployment=deployment,
        sample_hash=split_hash,
        row_index=split_row,
        detector_index=0,
        verdict=split_ev0["verdict"],
        confidence_bps=split_ev0["confidence_bps"],
        model_id=split_ev0["model_id"],
        evidence_hash=split_ev0["evidence_hash"],
    )
    tx_s1, cv_s1 = submit_custom(
        contract=contract,
        w3=w3,
        deployment=deployment,
        sample_hash=split_hash,
        row_index=split_row,
        detector_index=1,
        verdict=split_ev1["verdict"],
        confidence_bps=split_ev1["confidence_bps"],
        model_id=split_ev1["model_id"],
        evidence_hash=split_ev1["evidence_hash"],
    )
    split_atts = chain.read_all_attestations(contract, split_hash)
    third_exists = bool(split_atts[2]["exists"])
    split_verify = verify.verify_sample(split_hash, row_index=split_row)

    # Centralized baseline with the same two split rows, then an operator override.
    central_split_ev0 = service.prepare_evidence(split_analysis, split_dets[0], root=config.CENTRAL_EVIDENCE_DIR)
    central_split_ev1 = service.prepare_evidence(split_analysis, split_dets[1], root=config.CENTRAL_EVIDENCE_DIR)
    for idx, ev in ((0, central_split_ev0), (1, central_split_ev1)):
        registry_central.record_central_attestation(
            sample_hash=split_hash,
            row_index=split_row,
            detector_id=ev["detector_id"],
            detector_address=deployment["detectors"][idx]["address"],
            verdict=ev["verdict"],
            confidence_bps=ev["confidence_bps"],
            model_id=ev["model_id"],
            evidence_hash=ev["evidence_hash"],
            timestamp=int(time.time()),
        )
    central_split_unfinalized = registry_central.finalize_central(split_hash, split_row)
    registry_central.admin_alter_verdict(split_hash, 1)
    central_split_override = verify.central_baseline_audit(split_hash)
    t7_passed = bool(
        split_ev0["verdict"] != split_ev1["verdict"]
        and cv_s0["finalized"] is False
        and cv_s1["finalized"] is False
        and cv_s1["malicious_votes"] == 1
        and cv_s1["benign_votes"] == 1
        and not third_exists
        and split_verify["ok"]
        and central_split_override is not None
        and central_split_override["served"]["finalized"] is True
    )
    add_check(
        {
            "id": "T7",
            "name": "Third detector offline; remaining two split 1-1",
            "expected": (
                "No verdict is finalised on-chain (safety over liveness); integrity verification still passes. "
                "A centralized operator can still write and serve a verdict directly."
            ),
            "sample": {"row_index": split_row, "sample_hash": split_hash, "true_label": split_fx["true_label_name"]},
            "sequence": [
                {
                    "step": "detector 0 attests",
                    "detector_id": split_dets[0]["detector_id"],
                    "verdict": split_ev0["verdict"],
                    "tx_hash": tx_s0["tx_hash"],
                    "verdict_state": cv_s0,
                },
                {
                    "step": "detector 1 attests opposite verdict",
                    "detector_id": split_dets[1]["detector_id"],
                    "verdict": split_ev1["verdict"],
                    "tx_hash": tx_s1["tx_hash"],
                    "verdict_state": cv_s1,
                },
            ],
            "third_detector_attested": third_exists,
            "final_verdict": cv_s1,
            "verification_ok": split_verify["ok"],
            "verification_note": "ok=True means the partial records are consistent and tamper-evident; finalized=False means no verdict exists.",
            "centralized_baseline": {
                "unfinalized_with_two_split_rows": central_split_unfinalized,
                "after_operator_override_audit": central_split_override,
            },
            "passed": t7_passed,
        }
    )

    # ------------------------------------------------------------------ output
    passed_count = sum(1 for c in checks if c["passed"])
    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "chain_id": deployment["chain_id"],
            "contract_address": deployment["address"],
            "deployment_tx": deployment["deployment_tx"],
            "automine": True,
        },
        "main_sample": {
            "row_index": main_row,
            "sample_hash": main_hash,
            "true_label": main_fx["true_label_name"],
            "family": main_fx["family"],
            "onchain_verdict": main_verdict,
            "initial_verification_ok": initial_verification["ok"],
        },
        "checks": checks,
        "summary": {
            "total": len(checks),
            "passed": passed_count,
            "failed": len(checks) - passed_count,
            "all_passed": passed_count == len(checks),
        },
    }
    (config.RESULTS_DIR / "security_checks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    lines = [
        "# Security and tamper-evidence checks",
        "",
        f"- Generated: {out['generated_at']}",
        f"- Contract: `{deployment['address']}` on local Hardhat chain {deployment['chain_id']}",
        f"- Result: **{passed_count}/{len(checks)} checks passed**",
        f"- Main sample: row {main_row}, true label {main_fx['true_label_name']}, family {main_fx['family']}",
        "",
        "| ID | Check | Expected | Observed | Result |",
        "|---|---|---|---|---|",
    ]

    def observed_short(c: dict[str, Any]) -> str:
        if c["id"] in ("T1", "T2"):
            return f"reverted={c['reverted']}, state unchanged={c['state_unchanged']}"
        if c["id"] == "T3":
            return f"issues={c['issue_codes']}, chain unchanged={c['chain_state_unchanged']}, restored ok={c['verification_ok_after_restore']}"
        if c["id"] == "T4":
            base = c["centralized_baseline"]
            return (
                f"issues={c['issue_codes']}, restored ok={c['verification_ok_after_restore']}; "
                f"central served {base['served_before']} -> {base['served_after_tamper']} undetected"
            )
        if c["id"] == "T5":
            return f"issues={c['issue_codes']}, restored ok={c['verification_ok_after_restore']}"
        if c["id"] == "T6":
            fv = c["final_verdict"]
            return (
                f"after 2 votes finalized=False (1-1); after 3rd finalized={fv['finalized']} "
                f"verdict={fv['verdict_label']} ({fv['malicious_votes']} malicious / {fv['benign_votes']} benign); "
                f"verifier ok={c['verification_ok']}"
            )
        if c["id"] == "T7":
            fv = c["final_verdict"]
            return (
                f"finalized={fv['finalized']}, votes={fv['malicious_votes']}-{fv['benign_votes']}, "
                f"third attested={c['third_detector_attested']}, verifier ok={c['verification_ok']}; "
                f"central operator override served verdict={c['centralized_baseline']['after_operator_override_audit']['served']['verdict']}"
            )
        return ""

    for c in checks:
        lines.append(
            f"| {c['id']} | {c['name']} | {c['expected']} | {observed_short(c)} | {'PASS' if c['passed'] else 'FAIL'} |"
        )
    lines += [
        "",
        "## Notes",
        "",
        "- T1-T7 are scripted against a fresh deployment via `scripts/tamper_demo.py`.",
        "- The on-chain guarantee is integrity of recorded claims and quorum enforcement, not detector truthfulness; T6 assumes at least two honest detectors.",
        "- Deleting evidence (T5) is an availability attack: the on-chain verdict remains, but the verifier fails closed instead of pretending the evidence exists.",
        "- Local Hardhat automine is a single-node testbed; these checks do not test chain-level attacks or real decentralisation.",
    ]
    (config.RESULTS_DIR / "security_checks.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    for c in checks:
        log(f"{c['id']}: {'PASS' if c['passed'] else 'FAIL'}")
    log(f"Security checks complete: {passed_count}/{len(checks)} passed. Wrote security_checks.json/.md.")


if __name__ == "__main__":
    main()
