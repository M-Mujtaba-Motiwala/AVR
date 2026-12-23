// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

/// @title ThreatRegistry
/// @notice Quorum-attested verdict registry for static-malware detector outputs.
/// @dev Membership is fixed at deployment (exactly three detector addresses).
///      There is no owner or admin after deployment.
contract ThreatRegistry {
    uint8 public constant QUORUM = 2;
    uint8 public constant DETECTOR_COUNT = 3;

    struct Attestation {
        uint8 verdict; // 0 = benign, 1 = malicious
        uint16 confidenceBps; // 0..10000
        bytes32 modelId;
        bytes32 evidenceHash; // keccak256 of canonical off-chain evidence JSON
        uint64 timestamp;
        bool exists;
    }

    struct Verdict {
        bool finalized;
        uint8 verdict;
        uint8 maliciousVotes;
        uint8 benignVotes;
        uint64 finalizedAt;
    }

    mapping(address => bool) public isDetector;
    uint8 public detectorCount;

    mapping(bytes32 => mapping(address => Attestation)) private _attestations;
    mapping(bytes32 => Verdict) private _verdicts;

    event AttestationSubmitted(
        bytes32 indexed sampleHash,
        address indexed detector,
        uint8 verdict,
        uint16 confidenceBps,
        bytes32 modelId,
        bytes32 evidenceHash,
        uint64 timestamp
    );

    event VerdictFinalized(bytes32 indexed sampleHash, uint8 verdict, uint64 timestamp);

    constructor(address[] memory detectors) {
        require(detectors.length == DETECTOR_COUNT, "need 3 detectors");
        for (uint256 i = 0; i < detectors.length; i++) {
            address detector = detectors[i];
            require(detector != address(0), "zero detector");
            require(!isDetector[detector], "duplicate detector");
            isDetector[detector] = true;
        }
        detectorCount = DETECTOR_COUNT;
    }

    /// @notice Submit one detector's attestation for a sample.
    /// @dev Finalises the verdict as soon as two attestations agree. Further
    ///      attestations are still recorded for audit but cannot change it.
    function attest(
        bytes32 sampleHash,
        uint8 verdict,
        uint16 confidenceBps,
        bytes32 modelId,
        bytes32 evidenceHash
    ) external {
        require(isDetector[msg.sender], "not detector");
        require(sampleHash != bytes32(0), "zero sample hash");
        require(verdict <= 1, "invalid verdict");
        require(confidenceBps <= 10000, "invalid confidence");
        require(modelId != bytes32(0), "zero model id");
        require(evidenceHash != bytes32(0), "zero evidence hash");

        Attestation storage attestation = _attestations[sampleHash][msg.sender];
        require(!attestation.exists, "already attested");

        uint64 timestamp = uint64(block.timestamp);
        attestation.verdict = verdict;
        attestation.confidenceBps = confidenceBps;
        attestation.modelId = modelId;
        attestation.evidenceHash = evidenceHash;
        attestation.timestamp = timestamp;
        attestation.exists = true;

        Verdict storage finalVerdict = _verdicts[sampleHash];
        if (verdict == 1) {
            finalVerdict.maliciousVotes += 1;
        } else {
            finalVerdict.benignVotes += 1;
        }

        emit AttestationSubmitted(
            sampleHash,
            msg.sender,
            verdict,
            confidenceBps,
            modelId,
            evidenceHash,
            timestamp
        );

        if (!finalVerdict.finalized) {
            if (verdict == 1 && finalVerdict.maliciousVotes >= QUORUM) {
                finalVerdict.finalized = true;
                finalVerdict.verdict = 1;
                finalVerdict.finalizedAt = timestamp;
                emit VerdictFinalized(sampleHash, 1, timestamp);
            } else if (verdict == 0 && finalVerdict.benignVotes >= QUORUM) {
                finalVerdict.finalized = true;
                finalVerdict.verdict = 0;
                finalVerdict.finalizedAt = timestamp;
                emit VerdictFinalized(sampleHash, 0, timestamp);
            }
        }
    }

    /// @notice Read the final verdict and vote tallies for a sample.
    function getVerdict(bytes32 sampleHash)
        external
        view
        returns (
            bool finalized,
            uint8 verdict,
            uint8 maliciousVotes,
            uint8 benignVotes,
            uint64 finalizedAt
        )
    {
        Verdict storage v = _verdicts[sampleHash];
        return (v.finalized, v.verdict, v.maliciousVotes, v.benignVotes, v.finalizedAt);
    }

    /// @notice Read a detector's stored attestation for a sample.
    function getAttestation(bytes32 sampleHash, address detector)
        external
        view
        returns (
            bool exists,
            uint8 verdict,
            uint16 confidenceBps,
            bytes32 modelId,
            bytes32 evidenceHash,
            uint64 timestamp
        )
    {
        Attestation storage a = _attestations[sampleHash][detector];
        return (a.exists, a.verdict, a.confidenceBps, a.modelId, a.evidenceHash, a.timestamp);
    }
}
