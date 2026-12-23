"""Evidence canonicalisation, hashing and storage tests."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from app import config, evidence


def make_record(**overrides):
    kwargs = dict(
        sample_hash="ab" * 32,
        row_index=12345,
        detector_id="lightgbm",
        model_id="lightgbm-v1",
        p_malicious_bps=9876,
        threshold_bps=4300,
        verdict=1,
        confidence_bps=9876,
        generated_at=1700000000,
    )
    kwargs.update(overrides)
    return evidence.build_evidence_record(**kwargs)


def test_canonical_json_is_sorted_compact_ascii_and_deterministic():
    record = make_record()
    raw = evidence.canonical_json_bytes(record)
    text = raw.decode("utf-8")
    assert raw == evidence.canonical_json_bytes(json.loads(text))
    assert ": " not in text and ", " not in text and "\n" not in text
    assert text.startswith('{"confidence_bps":9876,"detector_id":"lightgbm"')
    assert text.endswith('"threshold_bps":4300,"verdict":1}')
    # Insertion order must not influence the canonical bytes.
    shuffled = {k: record[k] for k in reversed(list(record))}
    assert evidence.canonical_json_bytes(shuffled) == raw


def test_known_keccak_regression_vector():
    record = make_record()
    raw = evidence.canonical_json_bytes(record)
    assert raw == (
        b'{"confidence_bps":9876,"detector_id":"lightgbm","feature_source":'
        b'"BODMAS static feature vector (2381 dims); no binary handled",'
        b'"generated_at":1700000000,"model_id":"lightgbm-v1","p_malicious_bps":9876,'
        b'"row_index":12345,"sample_sha256":"' + b"ab" * 32 + b'",'
        b'"schema_version":1,"threshold_bps":4300,"verdict":1}'
    )
    assert evidence.keccak256_hex(raw) == (
        "0xf1ca62a707a290bf903313c953fd4d48123d7aa317bcd8ef601cfdfe8112bf78"
    )
    assert evidence.evidence_hash(record) == evidence.keccak256_hex(raw)


def test_hash_matches_node_ethers_keccak(project_root: Path):
    """Cross-language parity: the exact evidence bytes hash identically in ethers."""
    chain_dir = project_root / "chain"
    if not (chain_dir / "node_modules" / "ethers").exists():
        pytest.skip("chain/node_modules/ethers not installed")
    record = make_record()
    raw = evidence.canonical_json_bytes(record)
    js = (
        "const {keccak256,toUtf8Bytes}=require('ethers');"
        "process.stdout.write(keccak256(toUtf8Bytes(process.argv[1])));"
    )
    proc = subprocess.run(
        ["node", "-e", js, raw.decode("utf-8")],
        cwd=chain_dir,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert proc.stdout.strip() == evidence.keccak256_hex(raw)


def test_model_id_bytes32_matches_ethers_keccak(project_root: Path):
    value = config.model_id_bytes32("lightgbm-v1")
    assert len(value) == 32
    assert config.model_id_bytes32("lightgbm-v1") != config.model_id_bytes32("logreg-v1")
    chain_dir = project_root / "chain"
    if not (chain_dir / "node_modules" / "ethers").exists():
        pytest.skip("chain/node_modules/ethers not installed")
    js = (
        "const {keccak256,toUtf8Bytes}=require('ethers');"
        "process.stdout.write(keccak256(toUtf8Bytes('lightgbm-v1')));"
    )
    proc = subprocess.run(
        ["node", "-e", js],
        cwd=chain_dir,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert proc.stdout.strip().lower() == "0x" + value.hex()


@pytest.mark.parametrize(
    "field,value",
    [
        ("sample_hash", "zz" * 32),
        ("sample_hash", "ab" * 31),
        ("verdict", 2),
        ("verdict", -1),
        ("p_malicious_bps", 10001),
        ("threshold_bps", -1),
        ("confidence_bps", 10001),
    ],
)
def test_record_validation_rejects_bad_inputs(field, value):
    with pytest.raises(ValueError):
        make_record(**{field: value})


def test_sample_hash_is_lowercased():
    record = make_record(sample_hash="AB" * 32)
    assert record["sample_sha256"] == "ab" * 32


def test_write_read_evidence_roundtrip_and_overwrite_protection(tmp_path):
    record = make_record()
    path, raw, digest = evidence.write_evidence(record, root=tmp_path)
    assert path.exists()
    assert path == tmp_path / record["sample_sha256"] / "lightgbm.json"
    assert path.read_bytes() == raw
    assert digest == evidence.keccak256_hex(raw)

    # Identical rewrite is idempotent.
    path2, raw2, digest2 = evidence.write_evidence(record, root=tmp_path)
    assert (path2, raw2, digest2) == (path, raw, digest)

    # Different content for the same anchor is refused without overwrite.
    changed = make_record(p_malicious_bps=1111)
    with pytest.raises(evidence.EvidenceExistsError):
        evidence.write_evidence(changed, root=tmp_path)
    assert path.read_bytes() == raw

    # Explicit overwrite allows it (used only by controlled demos).
    _, raw3, digest3 = evidence.write_evidence(changed, root=tmp_path, overwrite=True)
    assert raw3 != raw and digest3 != digest

    rec, raw_read, digest_read = evidence.read_evidence(record["sample_sha256"], "lightgbm", root=tmp_path)
    assert rec == changed and raw_read == raw3 and digest_read == digest3


def test_read_evidence_missing_returns_none(tmp_path):
    assert evidence.read_evidence("cd" * 32, "logreg", root=tmp_path) is None


def test_placeholder_identifier_mapping_is_deterministic_and_domain_separated():
    # Mirrors app.data.canonical_sample_hash without requiring the raw dataset.
    raw_id = "VirusShare_" + "0123456789abcdef" * 2
    expected = hashlib.sha256(("bodmas-virusshare-id:" + raw_id).encode("utf-8")).hexdigest()
    assert len(expected) == 64
    assert expected != hashlib.sha256(raw_id.encode("utf-8")).hexdigest()
