import { expect } from "chai";
import { network } from "hardhat";

const { ethers, networkHelpers } = await network.create();

const ZERO32 = "0x" + "00".repeat(32);

function id(text: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(text));
}

const SAMPLE_1 = id("sample-1");
const SAMPLE_2 = id("sample-2");
const SAMPLE_3 = id("sample-3");
const MODEL_A = id("lightgbm-v1");
const MODEL_B = id("extratrees-v1");
const MODEL_C = id("logreg-v1");
const EVIDENCE_A = id("evidence-a");
const EVIDENCE_B = id("evidence-b");
const EVIDENCE_C = id("evidence-c");

async function deployRegistryFixture() {
  const [deployer, d1, d2, d3, outsider] = await ethers.getSigners();
  const registry = await ethers.deployContract("ThreatRegistry", [
    [d1.address, d2.address, d3.address],
  ]);
  await registry.waitForDeployment();
  return { registry, deployer, d1, d2, d3, outsider };
}

describe("ThreatRegistry", function () {
  describe("deployment and membership", function () {
    it("registers exactly three detectors and exposes no admin role", async function () {
      const { registry, d1, d2, d3, outsider } = await networkHelpers.loadFixture(
        deployRegistryFixture,
      );

      expect(await registry.detectorCount()).to.equal(3n);
      expect(await registry.QUORUM()).to.equal(2n);
      expect(await registry.isDetector(d1.address)).to.equal(true);
      expect(await registry.isDetector(d2.address)).to.equal(true);
      expect(await registry.isDetector(d3.address)).to.equal(true);
      expect(await registry.isDetector(outsider.address)).to.equal(false);
    });

    it("rejects zero addresses, duplicates, and wrong detector counts", async function () {
      const [, d1, d2] = await ethers.getSigners();
      const zero = "0x0000000000000000000000000000000000000000";

      await expect(
        ethers.deployContract("ThreatRegistry", [[zero, d2.address, d2.address]]),
      ).to.be.revertedWith("zero detector");

      await expect(
        ethers.deployContract("ThreatRegistry", [[d1.address, d2.address, d2.address]]),
      ).to.be.revertedWith("duplicate detector");

      await expect(
        ethers.deployContract("ThreatRegistry", [[d1.address, d2.address]]),
      ).to.be.revertedWith("need 3 detectors");

      await expect(
        ethers.deployContract("ThreatRegistry", [
          [d1.address, d2.address, "0x0000000000000000000000000000000000000001", "0x0000000000000000000000000000000000000002"],
        ]),
      ).to.be.revertedWith("need 3 detectors");
    });
  });

  describe("attestation validation", function () {
    it("stores an attestation and emits AttestationSubmitted", async function () {
      const { registry, d1 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_A),
      )
        .to.emit(registry, "AttestationSubmitted")
        .withArgs(SAMPLE_1, d1.address, 1n, 9000n, MODEL_A, EVIDENCE_A, (ts: bigint) => ts > 0n);

      const a = await registry.getAttestation(SAMPLE_1, d1.address);
      expect(a[0]).to.equal(true);
      expect(a[1]).to.equal(1n);
      expect(a[2]).to.equal(9000n);
      expect(a[3]).to.equal(MODEL_A);
      expect(a[4]).to.equal(EVIDENCE_A);
      expect(a[5]).to.be.greaterThan(0n);

      const v = await registry.getVerdict(SAMPLE_1);
      expect(v[0]).to.equal(false);
      expect(v[2]).to.equal(1n);
      expect(v[3]).to.equal(0n);
    });

    it("reverts for an unregistered account", async function () {
      const { registry, outsider } = await networkHelpers.loadFixture(deployRegistryFixture);
      await expect(
        registry.connect(outsider).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_A),
      ).to.be.revertedWith("not detector");
    });

    it("reverts for a duplicate attestation from the same detector", async function () {
      const { registry, d1 } = await networkHelpers.loadFixture(deployRegistryFixture);
      await registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_A);
      await expect(
        registry.connect(d1).attest(SAMPLE_1, 0, 8000, MODEL_A, EVIDENCE_B),
      ).to.be.revertedWith("already attested");
    });

    it("reverts on invalid field values", async function () {
      const { registry, d1 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await expect(
        registry.connect(d1).attest(ZERO32, 1, 9000, MODEL_A, EVIDENCE_A),
      ).to.be.revertedWith("zero sample hash");

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 2, 9000, MODEL_A, EVIDENCE_A),
      ).to.be.revertedWith("invalid verdict");

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 1, 10001, MODEL_A, EVIDENCE_A),
      ).to.be.revertedWith("invalid confidence");

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 1, 9000, ZERO32, EVIDENCE_A),
      ).to.be.revertedWith("zero model id");

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, ZERO32),
      ).to.be.revertedWith("zero evidence hash");
    });
  });

  describe("2-of-3 quorum", function () {
    it("finalises a malicious verdict as soon as two detectors agree", async function () {
      const { registry, d1, d2, d3 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_1, 1, 9100, MODEL_A, EVIDENCE_A);
      let v = await registry.getVerdict(SAMPLE_1);
      expect(v[0]).to.equal(false);

      // The second matching attestation finalises the verdict in the same transaction.
      await expect(registry.connect(d2).attest(SAMPLE_1, 1, 8700, MODEL_B, EVIDENCE_B)).to.emit(
        registry,
        "VerdictFinalized",
      );
      v = await registry.getVerdict(SAMPLE_1);
      expect(v[0]).to.equal(true);
      expect(v[1]).to.equal(1n);
      expect(v[2]).to.equal(2n);
      expect(v[3]).to.equal(0n);
      expect(v[4]).to.be.greaterThan(0n);

      const finalizedAt = v[4];

      // A later dissenting attestation is recorded for audit but cannot change the verdict.
      await expect(
        registry.connect(d3).attest(SAMPLE_1, 0, 9900, MODEL_C, EVIDENCE_C),
      )
        .to.emit(registry, "AttestationSubmitted")
        .withArgs(SAMPLE_1, d3.address, 0n, 9900n, MODEL_C, EVIDENCE_C, (ts: bigint) => ts > 0n);

      v = await registry.getVerdict(SAMPLE_1);
      expect(v[0]).to.equal(true);
      expect(v[1]).to.equal(1n);
      expect(v[2]).to.equal(2n);
      expect(v[3]).to.equal(1n);
      expect(v[4]).to.equal(finalizedAt);

      const a = await registry.getAttestation(SAMPLE_1, d3.address);
      expect(a[0]).to.equal(true);
      expect(a[1]).to.equal(0n);
    });

    it("finalises a benign verdict when two detectors agree on benign", async function () {
      const { registry, d1, d3 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_1, 0, 8000, MODEL_A, EVIDENCE_A);
      await registry.connect(d3).attest(SAMPLE_1, 0, 7500, MODEL_C, EVIDENCE_C);

      const v = await registry.getVerdict(SAMPLE_1);
      expect(v[0]).to.equal(true);
      expect(v[1]).to.equal(0n);
      expect(v[2]).to.equal(0n);
      expect(v[3]).to.equal(2n);
    });

    it("waits for the third vote on a 1-1 split and finalises the majority", async function () {
      const { registry, d1, d2, d3 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_2, 1, 9000, MODEL_A, EVIDENCE_A);
      await registry.connect(d2).attest(SAMPLE_2, 0, 8500, MODEL_B, EVIDENCE_B);

      let v = await registry.getVerdict(SAMPLE_2);
      expect(v[0]).to.equal(false);
      expect(v[2]).to.equal(1n);
      expect(v[3]).to.equal(1n);

      await registry.connect(d3).attest(SAMPLE_2, 1, 7800, MODEL_C, EVIDENCE_C);
      v = await registry.getVerdict(SAMPLE_2);
      expect(v[0]).to.equal(true);
      expect(v[1]).to.equal(1n);
      expect(v[2]).to.equal(2n);
      expect(v[3]).to.equal(1n);
    });

    it("finalises a benign majority on a 2-1 split", async function () {
      const { registry, d1, d2, d3 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_3, 0, 9000, MODEL_A, EVIDENCE_A);
      await registry.connect(d2).attest(SAMPLE_3, 1, 9000, MODEL_B, EVIDENCE_B);
      await registry.connect(d3).attest(SAMPLE_3, 0, 9000, MODEL_C, EVIDENCE_C);

      const v = await registry.getVerdict(SAMPLE_3);
      expect(v[0]).to.equal(true);
      expect(v[1]).to.equal(0n);
      expect(v[2]).to.equal(1n);
      expect(v[3]).to.equal(2n);
    });

    it("still rejects a duplicate even after the verdict is finalised", async function () {
      const { registry, d1, d2 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_A);
      await registry.connect(d2).attest(SAMPLE_1, 1, 9000, MODEL_B, EVIDENCE_B);

      await expect(
        registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_C),
      ).to.be.revertedWith("already attested");
    });

    it("keeps samples independent and returns empty state for unknown samples", async function () {
      const { registry, d1, d2, d3 } = await networkHelpers.loadFixture(deployRegistryFixture);

      await registry.connect(d1).attest(SAMPLE_1, 1, 9000, MODEL_A, EVIDENCE_A);
      await registry.connect(d2).attest(SAMPLE_1, 1, 9000, MODEL_B, EVIDENCE_B);
      const v2 = await registry.getVerdict(SAMPLE_2);
      expect(v2[0]).to.equal(false);
      expect(v2[1]).to.equal(0n);
      expect(v2[2]).to.equal(0n);
      expect(v2[3]).to.equal(0n);
      expect(v2[4]).to.equal(0n);

      const empty = await registry.getAttestation(SAMPLE_2, d3.address);
      expect(empty[0]).to.equal(false);
    });
  });
});
