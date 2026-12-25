const { expect } = require("chai");
const { ethers } = require("hardhat");
const { getTreasuryFactory } = require("./helpers/treasuryFactory");
const { buildAllocationMerklePackage } = require("../tools/merkle/allocations");

describe("Ring-1 Custody, Privacy, Carry-Forward & Anti-Spam Hardening", function () {
  const toUnits = (v, dec = 6) => ethers.parseUnits(String(v), dec);
  const THREE_DAYS = 3 * 24 * 60 * 60;
  const SEVEN_DAYS = 7 * 24 * 60 * 60;
  const THIRTY_DAYS = 30 * 24 * 60 * 60;
  const STALE_DELAY = 180 * 24 * 60 * 60;

  const DisputeResolution = {
    RELEASE_TO_PHARMACY: 0,
    SEND_TO_PATIENT_FUND: 1,
    DISMISS: 2,
    DISMISS_RESTORE_CLAIM: 3,
    RELEASE_PARTIAL: 4,
  };

  let usdc;
  let treasury;
  let timelock;
  let council;
  let rootConfirmer;
  let guardian;
  let patientFund;
  let environmentalFund;
  let depositor;
  let relayer;
  let issuer;
  let pharmacyA;
  let pharmacyB;
  let freshRecipientA;
  let freshRecipientB;
  let attacker;

  function evHash(label) {
    return ethers.keccak256(ethers.toUtf8Bytes(label));
  }

  async function warp(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function expectRevert(promise, snippet) {
    let failed = false;
    try {
      await promise;
    } catch (err) {
      failed = true;
      const msg = [err?.message, err?.shortMessage, err?.errorName].filter(Boolean).join(" | ");
      expect(msg).to.contain(snippet);
    }
    if (!failed) {
      expect.fail(`Expected revert containing "${snippet}"`);
    }
  }

  async function assertZeroDeltaSolvency(label = "") {
    const [isSolvent, delta, expectedBal, actualBal] = await treasury.solvencyCheck();
    expect(isSolvent, `insolvent (${label})`).to.equal(true);
    expect(delta, `non-zero delta (${label})`).to.equal(0n);
    expect(expectedBal, `expected != actual (${label})`).to.equal(actualBal);
  }

  let saltCounter = 1n;
  async function timelockExec(callData) {
    const salt = ethers.zeroPadValue(ethers.toBeHex(saltCounter++), 32);
    const target = await treasury.getAddress();
    await timelock.connect(council).schedule(target, 0, callData, ethers.ZeroHash, salt, 1);
    await warp(2);
    return timelock.execute(target, 0, callData, ethers.ZeroHash, salt);
  }

  async function eip712Domain() {
    const net = await ethers.provider.getNetwork();
    return {
      name: "PBMRebateTreasury",
      version: "1",
      chainId: net.chainId,
      verifyingContract: await treasury.getAddress(),
    };
  }

  const CLAIM_AUTH_TYPES = {
    ClaimAuthorization: [
      { name: "epoch", type: "uint256" },
      { name: "claimant", type: "address" },
      { name: "recipient", type: "address" },
      { name: "amount", type: "uint256" },
      { name: "eligibleCap", type: "uint256" },
      { name: "nonce", type: "uint256" },
      { name: "deadline", type: "uint256" },
      { name: "allowPartial", type: "bool" },
    ],
  };

  const EXCLUSION_CRED_TYPES = {
    ExclusionDisputeCredential: [
      { name: "epoch", type: "uint256" },
      { name: "pharmacy", type: "address" },
      { name: "nonce", type: "uint256" },
      { name: "evidenceHash", type: "bytes32" },
      { name: "deadline", type: "uint256" },
    ],
  };

  beforeEach(async function () {
    const signers = await ethers.getSigners();
    [
      council,
      rootConfirmer,
      guardian,
      patientFund,
      environmentalFund,
      depositor,
      relayer,
      issuer,
      pharmacyA,
      pharmacyB,
      freshRecipientA,
      freshRecipientB,
      attacker,
    ] = signers;

    const Token = await ethers.getContractFactory("MockBlacklistableERC20");
    usdc = await Token.deploy("Mock USDC", "mUSDC", 6);
    await usdc.waitForDeployment();

    const Timelock = await ethers.getContractFactory("TimelockController");
    timelock = await Timelock.deploy(1, [council.address], [ethers.ZeroAddress], council.address);
    await timelock.waitForDeployment();

    const Treasury = await getTreasuryFactory();
    treasury = await Treasury.deploy(
      await usdc.getAddress(),
      patientFund.address,
      environmentalFund.address,
      toUnits("10000"), // dailyVolumeCap = $10,000
      toUnits("1000"),  // minimumEpochVolume = $1,000
      council.address,
      rootConfirmer.address,
      await timelock.getAddress(),
      guardian.address
    );
    await treasury.waitForDeployment();

    await usdc.mint(depositor.address, toUnits("500000"));
    await usdc.connect(depositor).approve(await treasury.getAddress(), toUnits("500000"));
    await treasury.connect(depositor).depositRebate(toUnits("100000"), "Q4 PBM Rebate Pool");
    await assertZeroDeltaSolvency("post-setup");
  });

  describe("D-01: 3-Day Epoch Duration & 7-Day Proposal Expiry Boundaries", function () {
    it("enforces 3-day MIN_EPOCH_DURATION and 7-day ROOT_PROPOSAL_EXPIRY", async function () {
      const pkg = buildAllocationMerklePackage([
        { pharmacy: pharmacyA.address, grossAmount: toUnits("2000"), eligibleCap: toUnits("2000") },
      ]);
      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);

      // Still valid after 6 days (would have expired under old 3-day window)
      await warp(6 * 24 * 60 * 60);
      await expectRevert(treasury.clearExpiredProposal(0), "NotExpired");

      // Expires strictly after 7 days
      await warp(24 * 60 * 60 + 2);
      await expectRevert(treasury.connect(rootConfirmer).confirmRoot(0), "ProposalExpired");
      await treasury.clearExpiredProposal(0);

      // Re-propose, confirm, claim, and test 3-day MIN_EPOCH_DURATION
      const FreshTreasury = await getTreasuryFactory();
      const t2 = await FreshTreasury.deploy(
        await usdc.getAddress(),
        patientFund.address,
        environmentalFund.address,
        toUnits("10000"),
        toUnits("1000"),
        council.address,
        rootConfirmer.address,
        await timelock.getAddress(),
        guardian.address
      );
      await usdc.connect(depositor).approve(await t2.getAddress(), toUnits("10000"));
      await t2.connect(depositor).depositRebate(toUnits("10000"), "seed");
      await t2.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await t2.connect(rootConfirmer).confirmRoot(0);
      await t2.connect(pharmacyA).claim(toUnits("2000"), toUnits("2000"), pkg.entries[0].proof);

      await warp(2 * 24 * 60 * 60);
      await expectRevert(t2.connect(council).finalizeEpoch(), "EpochTooShort");

      await warp(24 * 60 * 60 + 2);
      await t2.connect(council).finalizeEpoch();
      expect(await t2.currentEpoch()).to.equal(1n);
    });
  });

  describe("D-02: USDC Address-Freeze Pull Isolation (accruedPatientFund)", function () {
    it("allows pharmacy claims and dispute releases to succeed even when patientFund is blacklisted", async function () {
      const pkg = buildAllocationMerklePackage([
        { pharmacy: pharmacyA.address, grossAmount: toUnits("2000"), eligibleCap: toUnits("2000") },
        { pharmacy: pharmacyB.address, grossAmount: toUnits("1000"), eligibleCap: toUnits("1000") },
      ]);
      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(0);

      // Centralized stablecoin issuer freezes patientFund!
      await usdc.setBlacklisted(patientFund.address, true);

      const pharmABefore = await usdc.balanceOf(pharmacyA.address);
      await treasury
        .connect(pharmacyA)
        .claim(pkg.entries[0].grossAmount, pkg.entries[0].eligibleCap, pkg.entries[0].proof);
      expect((await usdc.balanceOf(pharmacyA.address)) - pharmABefore).to.equal(toUnits("1800"));
      expect(await treasury.accruedPatientFund()).to.equal(toUnits("200"));
      await assertZeroDeltaSolvency("claim while patientFund frozen");

      // Pharmacy B flags and gets released while patientFund is still frozen
      await treasury
        .connect(pharmacyB)
        .flagClaim(0, pkg.entries[1].grossAmount, pkg.entries[1].eligibleCap, pkg.entries[1].proof, evHash("b-flag"));
      const pharmBBefore = await usdc.balanceOf(pharmacyB.address);
      await treasury
        .connect(council)
        .resolveClaim(0, pharmacyB.address, DisputeResolution.RELEASE_TO_PHARMACY, evHash("b-release"));
      expect((await usdc.balanceOf(pharmacyB.address)) - pharmBBefore).to.equal(toUnits("900"));
      expect(await treasury.accruedPatientFund()).to.equal(toUnits("300"));
      await assertZeroDeltaSolvency("resolveClaim while patientFund frozen");

      // Flushing fails cleanly while patientFund remains frozen, preserving accruedPatientFund
      await expectRevert(treasury.withdrawPatientFund(), "BlacklistedAccount");
      expect(await treasury.accruedPatientFund()).to.equal(toUnits("300"));

      // Once unfrozen, permissionless withdrawPatientFund flushes 100% of accrued funds
      await usdc.setBlacklisted(patientFund.address, false);
      await treasury.connect(relayer).withdrawPatientFund();
      expect(await treasury.accruedPatientFund()).to.equal(0n);
      expect(await usdc.balanceOf(patientFund.address)).to.equal(toUnits("300"));
      await assertZeroDeltaSolvency("after withdrawPatientFund");
    });
  });

  describe("D-03: EIP-712 Gas-Relayer Routing, ERC-1271 Co-ops & Fixed-Denomination Tranches", function () {
    it("executes gasless EIP-712 claims from a 0-ETH ephemeral wallet and an ERC-1271 co-op Safe to fresh recipients", async function () {
      const ephemeralWallet = ethers.Wallet.createRandom().connect(ethers.provider);
      expect(await ethers.provider.getBalance(ephemeralWallet.address)).to.equal(0n);

      const ERC1271 = await ethers.getContractFactory("MockERC1271Verifier");
      const coopSafe = await ERC1271.deploy(pharmacyB.address);
      await coopSafe.waitForDeployment();
      const coopAddr = await coopSafe.getAddress();

      // Use D-03 co-op aggregation + fixed $1,000 tranches via tools/merkle/allocations.js
      const trancheSize = toUnits("1000");
      const pkg = buildAllocationMerklePackage(
        [
          {
            pharmacy: pharmacyA.address,
            grossAmount: toUnits("1250"), // 1 tranche of $1,000 + $250 carry remainder
            eligibleCap: toUnits("1250"),
            trancheClaimants: [ephemeralWallet.address],
          },
          {
            coopAddress: coopAddr,
            grossAmount: toUnits("600"),
            eligibleCap: toUnits("600"),
            trancheClaimants: [coopAddr],
          },
          {
            coopAddress: coopAddr,
            grossAmount: toUnits("400"),
            eligibleCap: toUnits("400"),
          },
        ],
        { aggregateCoop: true, trancheSize }
      );

      expect(pkg.entries.length).to.equal(2);
      expect(pkg.entries[0].grossAmount).to.equal(trancheSize.toString());
      expect(pkg.entries[1].grossAmount).to.equal(trancheSize.toString());
      expect(pkg.carryRemainders.length).to.equal(1);
      expect(pkg.carryRemainders[0].remainderGrossAmount).to.equal(toUnits("250").toString());

      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(0);

      const domain = await eip712Domain();
      const latest = await ethers.provider.getBlock("latest");
      const deadline = BigInt(latest.timestamp) + 3600n;

      // 1. Ephemeral 0-ETH wallet signs EIP-712 authorization -> relayer submits -> freshRecipientA paid
      const ephEntry = pkg.entries.find((e) => e.pharmacy === ephemeralWallet.address);
      const auth1 = {
        claimant: ephemeralWallet.address,
        recipient: freshRecipientA.address,
        amount: BigInt(ephEntry.grossAmount),
        eligibleCap: BigInt(ephEntry.eligibleCap),
        deadline,
        allowPartial: false,
      };
      const sig1 = await ephemeralWallet.signTypedData(domain, CLAIM_AUTH_TYPES, {
        epoch: 0n,
        ...auth1,
        nonce: 0n,
      });

      await treasury.connect(relayer).claimWithAuthorization(auth1, ephEntry.proof, sig1);
      expect(await usdc.balanceOf(freshRecipientA.address)).to.equal(toUnits("900"));
      expect(await treasury.authNonces(ephemeralWallet.address)).to.equal(1n);

      // Replay fails (nonce incremented + leaf claimed)
      await expectRevert(
        treasury.connect(relayer).claimWithAuthorization(auth1, ephEntry.proof, sig1),
        "InvalidSignature"
      );

      // 2. ERC-1271 Co-op Safe signs via pharmacyB -> relayer submits -> freshRecipientB paid
      const coopEntry = pkg.entries.find((e) => e.pharmacy === coopAddr);
      const auth2 = {
        claimant: coopAddr,
        recipient: freshRecipientB.address,
        amount: BigInt(coopEntry.grossAmount),
        eligibleCap: BigInt(coopEntry.eligibleCap),
        deadline,
        allowPartial: false,
      };
      const sig2 = await pharmacyB.signTypedData(domain, CLAIM_AUTH_TYPES, {
        epoch: 0n,
        ...auth2,
        nonce: 0n,
      });

      await treasury.connect(relayer).claimWithAuthorization(auth2, coopEntry.proof, sig2);
      expect(await usdc.balanceOf(freshRecipientB.address)).to.equal(toUnits("900"));
      await assertZeroDeltaSolvency("after EIP-712 + ERC-1271 claims");
    });
  });

  describe("D-05 & Anti-Spam #1/#2/#3: Dispute Bonds, Credentials, Deposit Floor & Sanction Appeals", function () {
    it("slashes dismissed exclusion bonds to accruedPatientFund, refunds valid/retracted bonds, and accepts trusted credentials with 0 bond", async function () {
      const pkg = buildAllocationMerklePackage([
        { pharmacy: pharmacyA.address, grossAmount: toUnits("2000"), eligibleCap: toUnits("2000") },
      ]);
      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(0);
      await treasury.connect(depositor).fundExclusionRemediation(toUnits("5000"));

      // Configure anti-spam: minDeposit = $50, bond = $100, requireCredWhenUnbonded = true, trusted issuer
      const bond = toUnits("100");
      await treasury
        .connect(council)
        .configureAntiSpam(toUnits("50"), bond, true, issuer.address, true);

      const state0 = await treasury.ring1State(issuer.address);
      expect(state0.minDeposit).to.equal(toUnits("50"));
      expect(state0.exclusionBond).to.equal(bond);
      expect(state0.requireCredential).to.equal(true);
      expect(state0.trustedIssuer).to.equal(true);

      // 1. Sybil attacker posts $100 bond and gets DISMISSED -> bond slashed to accruedPatientFund & re-flag blocked
      await usdc.mint(attacker.address, bond * 2n);
      await usdc.connect(attacker).approve(await treasury.getAddress(), bond * 2n);
      await treasury.connect(attacker).flagExclusion(0, toUnits("500"), evHash("sybil-1"));
      await assertZeroDeltaSolvency("bonded exclusion flagged");

      await treasury
        .connect(council)
        .resolveClaim(0, attacker.address, DisputeResolution.DISMISS, evHash("dismiss-sybil"));
      expect(await treasury.accruedPatientFund()).to.equal(bond);
      await assertZeroDeltaSolvency("bond slashed on DISMISS");

      await expectRevert(
        treasury.connect(attacker).flagExclusion(0, toUnits("500"), evHash("sybil-retry")),
        "DisputeAlreadyUsedInEpoch"
      );

      // 2. Honest pharmacyB posts $100 bond and is APPROVED + RELEASED -> receives 90% payout + 100% bond refund
      await usdc.mint(pharmacyB.address, bond);
      await usdc.connect(pharmacyB).approve(await treasury.getAddress(), bond);
      await treasury.connect(pharmacyB).flagExclusion(0, toUnits("500"), evHash("honest-bonded"));
      await treasury.connect(rootConfirmer).approveExclusionClaim(0, pharmacyB.address);
      await treasury
        .connect(council)
        .resolveClaim(0, pharmacyB.address, DisputeResolution.RELEASE_TO_PHARMACY, evHash("release-honest"));
      // Net 90% of $500 ($450) + $100 bond refund = $550
      expect(await usdc.balanceOf(pharmacyB.address)).to.equal(toUnits("550"));
      await assertZeroDeltaSolvency("bond refunded on RELEASE_TO_PHARMACY");

      // 3. When bond is set to 0 with requireCredWhenUnbonded = true, uncredentialed flagExclusion reverts,
      //    while issuer-signed flagExclusionWithCredential succeeds with 0 bond!
      await treasury.connect(council).configureAntiSpam(toUnits("50"), 0n, true, issuer.address, true);
      await expectRevert(
        treasury.connect(freshRecipientA).flagExclusion(0, toUnits("300"), evHash("no-cred")),
        "ExclusionCredentialRequired"
      );

      const latest = await ethers.provider.getBlock("latest");
      const deadline = BigInt(latest.timestamp) + 3600n;
      const credHash = evHash("credentialed-omission");
      const credSig = await issuer.signTypedData(await eip712Domain(), EXCLUSION_CRED_TYPES, {
        epoch: 0n,
        pharmacy: freshRecipientA.address,
        nonce: 0n,
        evidenceHash: credHash,
        deadline,
      });

      await treasury
        .connect(freshRecipientA)
        .flagExclusionWithCredential(0, toUnits("300"), credHash, issuer.address, deadline, credSig);
      expect(await treasury.flaggedAmount(0, freshRecipientA.address)).to.equal(toUnits("300"));
      await assertZeroDeltaSolvency("credentialed exclusion flagged");
    });

    it("supports DISMISS_RESTORE_CLAIM so a good-faith normal claimant can claim normally without re-flagging", async function () {
      const pkg = buildAllocationMerklePackage([
        { pharmacy: pharmacyA.address, grossAmount: toUnits("2000"), eligibleCap: toUnits("2000") },
      ]);
      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(0);

      await treasury
        .connect(pharmacyA)
        .flagClaim(0, toUnits("2000"), toUnits("2000"), pkg.entries[0].proof, evHash("good-faith-flag"));
      await treasury
        .connect(council)
        .resolveClaim(0, pharmacyA.address, DisputeResolution.DISMISS_RESTORE_CLAIM, evHash("restore-claim"));

      expect(await treasury.hasClaimed(0, pharmacyA.address)).to.equal(false);
      // Cannot re-flag in the same epoch
      await expectRevert(
        treasury
          .connect(pharmacyA)
          .flagClaim(0, toUnits("2000"), toUnits("2000"), pkg.entries[0].proof, evHash("re-flag-blocked")),
        "DisputeAlreadyUsedInEpoch"
      );

      // Can still claim verified Merkle leaf!
      await treasury.connect(pharmacyA).claim(toUnits("2000"), toUnits("2000"), pkg.entries[0].proof);
      expect(await usdc.balanceOf(pharmacyA.address)).to.equal(toUnits("1800"));
      await assertZeroDeltaSolvency("after DISMISS_RESTORE_CLAIM + claim");
    });

    it("blocks sanctioned/below-floor deposits, skips storage array bloat on 1-unit dust, and bounds sanction appeals (Anti-Spam #2 & #3)", async function () {
      const countBefore = await treasury.rebateDepositCount();

      // 1-unit dust (< minimumEpochVolume / 1000 = $1) credits pools without pushing to _rebateDeposits[]
      await treasury.connect(depositor).depositRebate(1n, "dust");
      expect(await treasury.rebateDepositCount()).to.equal(countBefore);
      await assertZeroDeltaSolvency("after 1-unit dust deposit");

      // Configure deposit floor = $10 -> 1-unit deposit now reverts DepositBelowMinimum
      await treasury.connect(council).configureAntiSpam(toUnits("10"), 0n, false, ethers.ZeroAddress, false);
      await expectRevert(treasury.connect(depositor).depositRebate(1n, "dust-blocked"), "DepositBelowMinimum");

      // Sanction attacker: blocks depositRebate, caps appealSanction reason <= 256B, locks repeat appeal until updateSanction
      await treasury.connect(council).updateSanction(attacker.address, true, "PBM front");
      await usdc.mint(attacker.address, toUnits("100"));
      await usdc.connect(attacker).approve(await treasury.getAddress(), toUnits("100"));
      await expectRevert(
        treasury.connect(attacker).depositRebate(toUnits("100"), "sanctioned-deposit"),
        "Sanctioned"
      );

      await expectRevert(
        treasury.connect(attacker).appealSanction("x".repeat(257), evHash("too-long")),
        "InvalidAppealReason"
      );
      await expectRevert(
        treasury.connect(attacker).appealSanction("", evHash("empty")),
        "InvalidAppealReason"
      );

      await treasury.connect(attacker).appealSanction("Requesting review", evHash("appeal-1"));
      await expectRevert(
        treasury.connect(attacker).appealSanction("Spamming appeal logs", evHash("appeal-2")),
        "AppealAlreadyPending"
      );

      // Council re-affirming or lifting sanction clears appealOpen lock
      await treasury.connect(council).updateSanction(attacker.address, true, "Reviewed; upheld");
      expect((await treasury.ring1State(attacker.address)).appealOpen).to.equal(false);
      await treasury.connect(attacker).appealSanction("New evidence submitted", evHash("appeal-3"));
    });
  });

  describe("D-06: Capped Partial & Carry-Forward Settlement Across Cap Ratchets", function () {
    it("settles up to remaining active cap room immediately, carries verified remainder to next epoch, and recalls stale carry after 180d", async function () {
      const pkg = buildAllocationMerklePackage([
        { pharmacy: pharmacyA.address, grossAmount: toUnits("3000"), eligibleCap: toUnits("3000") },
        { pharmacy: pharmacyB.address, grossAmount: toUnits("1500"), eligibleCap: toUnits("1500") },
      ]);
      await treasury.connect(council).proposeRoot(pkg.root, pkg.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(0);
      await treasury.connect(depositor).fundExclusionRemediation(toUnits("5000"));

      // Governance emergency-ratchets dailyVolumeCap down from $10,000 to $2,000 mid-epoch!
      await timelockExec(
        treasury.interface.encodeFunctionData("updateDailyCap", [toUnits("2000")])
      );

      // Standard full claim reverts — active caps are NEVER bypassed
      await expectRevert(
        treasury.connect(pharmacyA).claim(toUnits("3000"), toUnits("3000"), pkg.entries[0].proof),
        "DailyCapExceeded"
      );

      // Partial claim pays exact $2,000 cap room ($1,800 net) and carries $1,000 to next epoch
      const latest = await ethers.provider.getBlock("latest");
      const authPartial = {
        claimant: pharmacyA.address,
        recipient: freshRecipientA.address,
        amount: toUnits("3000"),
        eligibleCap: toUnits("3000"),
        deadline: BigInt(latest.timestamp) + 3600n,
        allowPartial: true,
      };
      await treasury.connect(pharmacyA).claimWithAuthorization(authPartial, pkg.entries[0].proof, "0x");
      expect(await usdc.balanceOf(freshRecipientA.address)).to.equal(toUnits("1800"));
      expect((await treasury.ring1State(pharmacyA.address)).carriedRoot).to.equal(toUnits("1000"));
      await assertZeroDeltaSolvency("after partial root claim");

      // Cannot settle carry in the same epoch
      await expectRevert(
        treasury.connect(pharmacyA).claimCarried(freshRecipientA.address, false),
        "CarryEpochNotAdvanced"
      );

      // Advance to Epoch 1 -> pharmacyA settles carried $1,000 ($900 net) within Epoch 1 cap!
      await warp(THREE_DAYS + 1);
      await treasury.connect(council).finalizeEpoch();
      expect(await treasury.currentEpoch()).to.equal(1n);

      await treasury.connect(pharmacyA).claimCarried(freshRecipientA.address, false);
      expect(await usdc.balanceOf(freshRecipientA.address)).to.equal(toUnits("2700"));
      expect((await treasury.ring1State(pharmacyA.address)).carriedRoot).to.equal(0n);
      await assertZeroDeltaSolvency("after Epoch 1 carried root settlement");

      // Epoch 1: Test RELEASE_PARTIAL on an exclusion dispute + Epoch 2 carry settlement + 180d recall guard
      const pkg1 = buildAllocationMerklePackage([
        { pharmacy: pharmacyB.address, grossAmount: toUnits("1800"), eligibleCap: toUnits("1800") },
      ]);
      await treasury.connect(council).proposeRoot(pkg1.root, pkg1.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(1);

      // Epoch 1 already has $1,000 volume used out of $2,000 dailyVolumeCap -> $1,000 cap room left!
      // Attacker/omitted pharmacy flags $1,600 exclusion -> confirmer approves -> council resolves RELEASE_PARTIAL
      await treasury.connect(attacker).flagExclusion(1, toUnits("1600"), evHash("omitted-ep1"));
      await treasury.connect(rootConfirmer).approveExclusionClaim(1, attacker.address);
      await treasury
        .connect(council)
        .resolveClaim(1, attacker.address, DisputeResolution.RELEASE_PARTIAL, evHash("partial-excl"));

      // Paid $1,000 gross ($900 net), carried $600 exclusion to Epoch 2
      expect(await usdc.balanceOf(attacker.address)).to.equal(toUnits("900"));
      expect((await treasury.ring1State(attacker.address)).carriedExclusion).to.equal(toUnits("600"));
      await assertZeroDeltaSolvency("after RELEASE_PARTIAL exclusion");

      // Advance to Epoch 2 -> settle carried exclusion + create a partial root carry for 180d stale recall check
      await warp(THREE_DAYS + 1);
      await treasury.connect(council).finalizeEpoch();
      await treasury.connect(attacker).claimCarried(freshRecipientB.address, true);
      expect(await usdc.balanceOf(freshRecipientB.address)).to.equal(toUnits("540"));
      expect((await treasury.ring1State(attacker.address)).carriedExclusion).to.equal(0n);

      // Epoch 2 root with $1,800 leaf when $600 volume already used ($1,400 cap room left -> $400 carried)
      await treasury.connect(council).proposeRoot(pkg1.root, pkg1.totalAmount);
      await treasury.connect(rootConfirmer).confirmRoot(2);
      const blk2 = await ethers.provider.getBlock("latest");
      await treasury.connect(pharmacyB).claimWithAuthorization(
        {
          claimant: pharmacyB.address,
          recipient: pharmacyB.address,
          amount: toUnits("1800"),
          eligibleCap: toUnits("1800"),
          deadline: BigInt(blk2.timestamp) + 3600n,
          allowPartial: true,
        },
        pkg1.entries[0].proof,
        "0x"
      );
      expect((await treasury.ring1State(pharmacyB.address)).carriedRoot).to.equal(toUnits("400"));

      await expectRevert(
        treasury.connect(council).recallStaleCarryForward(pharmacyB.address),
        "RecoveryDelayNotElapsed"
      );
      await warp(STALE_DELAY + 1);
      await treasury.connect(council).recallStaleCarryForward(pharmacyB.address);
      expect((await treasury.ring1State(pharmacyB.address)).carriedRoot).to.equal(0n);
      await assertZeroDeltaSolvency("after recallStaleCarryForward");
    });
  });

  // =========================================================================
  // 7. EIP-170 Runtime Ceiling & TreasuryDisputeLib Immutable Link
  // =========================================================================
  describe("7. EIP-170 Runtime Ceiling & TreasuryDisputeLib Immutable Link", function () {
    it("keeps PBMRebateTreasury runtime bytecode <= 21,500 B and immutably embeds linked TreasuryDisputeLib", async function () {
      const { deployTreasuryDisputeLib, getTreasuryFactory: getLinkedFactory } = require("./helpers/treasuryFactory");
      const libAddr = await deployTreasuryDisputeLib();
      const LinkedTreasury = await getLinkedFactory(undefined, libAddr);
      const linkedInstance = await LinkedTreasury.deploy(
        await usdc.getAddress(),
        patientFund.address,
        environmentalFund.address,
        toUnits("2000"),
        toUnits("100"),
        council.address,
        rootConfirmer.address,
        await timelock.getAddress(),
        guardian.address
      );
      await linkedInstance.waitForDeployment();
      const treasuryCode = await ethers.provider.getCode(await linkedInstance.getAddress());
      const runtimeBytes = (treasuryCode.length - 2) / 2;

      const hre = require("hardhat");
      expect(runtimeBytes).to.be.greaterThan(15_000);
      if (!hre.__SOLIDITY_COVERAGE_RUNNING) {
        expect(runtimeBytes).to.be.at.most(21_500);
      }
      expect(treasuryCode.toLowerCase()).to.include(libAddr.slice(2).toLowerCase());
      expect(treasuryCode).to.not.include("__$");
    });

    it("executes scripts/deploy-timelock-and-treasury.js end-to-end with linked TreasuryDisputeLib", async function () {
      const { main: deployMain } = require("../scripts/deploy-timelock-and-treasury");
      const [deployer] = await ethers.getSigners();
      const savedEnv = { ...process.env };
      try {
        process.env.TOKEN = await usdc.getAddress();
        process.env.PATIENT_FUND = patientFund.address;
        process.env.ENVIRONMENTAL_FUND = environmentalFund.address;
        process.env.COUNCIL = council.address;
        process.env.ROOT_CONFIRMER = rootConfirmer.address;
        process.env.GUARDIAN = guardian.address;
        process.env.INITIAL_DAILY_CAP = toUnits("2000").toString();
        process.env.MINIMUM_EPOCH_VOLUME = toUnits("100").toString();
        process.env.TIMELOCK_ADMIN = deployer.address;
        process.env.TIMELOCK_PROPOSERS = council.address;
        process.env.TIMELOCK_EXECUTORS = council.address;
        process.env.TIMELOCK_MIN_DELAY_SECONDS = "60";
        process.env.RENOUNCE_TIMELOCK_ADMIN = "true";

        const deployed = await deployMain();
        expect(ethers.isAddress(deployed.disputeLibAddress)).to.equal(true);
        expect(ethers.isAddress(deployed.treasuryAddress)).to.equal(true);
        expect(ethers.isAddress(deployed.verifierAddress)).to.equal(true);

        const deployedTreasury = await ethers.getContractAt("PBMRebateTreasury", deployed.treasuryAddress);
        const [isSolvent, delta] = await deployedTreasury.solvencyCheck();
        expect(isSolvent).to.equal(true);
        expect(delta).to.equal(0n);
      } finally {
        for (const k of Object.keys(process.env)) {
          if (!(k in savedEnv)) delete process.env[k];
        }
        Object.assign(process.env, savedEnv);
      }
    });
  });
});
