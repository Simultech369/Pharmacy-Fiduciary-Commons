// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "../../contracts/PBMRebateTreasury.sol";
import "../../contracts/mocks/MockERC20.sol";
import "@openzeppelin/contracts/governance/TimelockController.sol";

interface Vm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
}

/**
 * @title TreasuryFuzzHandler
 * @notice Bounded stateful action handler driving multi-epoch deposits, dual-Safe
 *         Merkle roots, claims, partial/carry-forward settlements, decoupled normal
 *         and exclusion disputes (with bonds, approvals, slashes, refunds, and 30d
 *         timeout retractions), recalls, and cap ratchets across PBMRebateTreasury
 *         and TreasuryDisputeLib.
 */
contract TreasuryFuzzHandler {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    PBMRebateTreasury public immutable treasury;
    MockERC20 public immutable token;
    TimelockController public immutable timelock;

    address public immutable council;
    address public immutable rootConfirmer;
    address public immutable depositor;
    address public immutable pharmacyA;
    address public immutable pharmacyB;
    address public immutable pharmacyC;

    uint256 public nonceCounter;
    uint256 public lastPatientFundBalance;
    bool public patientFundMonotonicBroken;

    // Ghost counters tracking non-reverting handler completions
    uint256 public ghost_flushPatientFundOk;
    uint256 public ghost_depositOk;
    uint256 public ghost_fundExclusionOk;
    uint256 public ghost_publishRootOk;
    uint256 public ghost_claimAOk;
    uint256 public ghost_partialRootClaimOk;
    uint256 public ghost_claimCarriedRootOk;
    uint256 public ghost_recallStaleCarryOk;
    uint256 public ghost_flagNormalBOk;
    uint256 public ghost_resolveNormalBOk;
    uint256 public ghost_flagExclusionCOk;
    uint256 public ghost_resolveExclusionReleaseOk;
    uint256 public ghost_resolveExclusionPartialOk;
    uint256 public ghost_resolveExclusionDismissOk;
    uint256 public ghost_claimCarriedExclusionOk;
    uint256 public ghost_retractDisputeOk;
    uint256 public ghost_finalizeEpochOk;
    uint256 public ghost_recallUnclaimedOk;
    uint256 public ghost_ratchetHardCapOk;

    mapping(uint256 => uint256) public epochLeafAmountA;
    mapping(uint256 => uint256) public epochLeafAmountB;
    mapping(uint256 => bytes32) public epochSiblingForA;
    mapping(uint256 => bytes32) public epochSiblingForB;
    mapping(uint256 => mapping(address => uint256)) public trackedExclusionBond;

    constructor(
        PBMRebateTreasury _treasury,
        MockERC20 _token,
        TimelockController _timelock,
        address _council,
        address _rootConfirmer,
        address _depositor,
        address _pharmacyA,
        address _pharmacyB,
        address _pharmacyC
    ) {
        treasury = _treasury;
        token = _token;
        timelock = _timelock;
        council = _council;
        rootConfirmer = _rootConfirmer;
        depositor = _depositor;
        pharmacyA = _pharmacyA;
        pharmacyB = _pharmacyB;
        pharmacyC = _pharmacyC;
    }

    function _checkPatientFundMonotonic() internal {
        uint256 currentBal = token.balanceOf(treasury.patientFund()) + treasury.accruedPatientFund();
        if (currentBal < lastPatientFundBalance) {
            patientFundMonotonicBroken = true;
        }
        lastPatientFundBalance = currentBal;
    }

    function _leaf(address account, uint256 amount) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encodePacked(account, amount, amount))));
    }

    function _timelockExec(bytes memory data) internal {
        nonceCounter += 1;
        bytes32 salt = bytes32(nonceCounter);
        vm.prank(council);
        timelock.schedule(address(treasury), 0, data, bytes32(0), salt, 1);
        vm.warp(block.timestamp + 2);
        timelock.execute(address(treasury), 0, data, bytes32(0), salt);
    }

    function actFlushPatientFund() external {
        if (treasury.accruedPatientFund() == 0) return;
        try treasury.withdrawPatientFund() {
            ghost_flushPatientFundOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actDeposit(uint96 rawAmount) external {
        uint256 amount = (uint256(rawAmount) % 50_000 ether) + 100 ether;
        if (token.balanceOf(depositor) < amount) return;

        vm.prank(depositor);
        token.approve(address(treasury), amount);
        vm.prank(depositor);
        treasury.depositRebate(amount, "foundry-fuzz");
        ghost_depositOk += 1;
        _checkPatientFundMonotonic();
    }

    function actConfigureBondAndFundExclusion(uint96 rawBond, uint96 rawReserve) external {
        uint256 dailyCap = treasury.dailyVolumeCap();
        uint256 maxBond = dailyCap / 20;
        if (maxBond == 0) return;
        uint256 cappedMaxBond = maxBond > 100 ether ? 100 ether : maxBond;
        uint256 bond = (uint256(rawBond) % cappedMaxBond) + 1 ether;
        if (bond > maxBond) bond = maxBond;

        vm.prank(council);
        try treasury.configureAntiSpam(0, bond, false, address(0), false) {} catch {}

        uint256 reserve = (uint256(rawReserve) % 2_000 ether) + 20 ether;
        if (token.balanceOf(depositor) < reserve) return;

        vm.prank(depositor);
        token.approve(address(treasury), reserve);
        vm.prank(depositor);
        try treasury.fundExclusionRemediation(reserve) {
            ghost_fundExclusionOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actPublishTwoLeafRoot(uint96 rawA, uint96 rawB) external {
        uint256 epoch = treasury.currentEpoch();
        if (treasury.epochMerkleRoot(epoch) != bytes32(0)) return;

        uint256 pool = treasury.distributionPool();
        uint256 cap = treasury.dailyVolumeCap();
        uint256 maxBudget = pool < cap ? pool : cap;
        if (maxBudget < 100 ether) return;

        uint256 amtA = (uint256(rawA) % (maxBudget / 2)) + 30 ether;
        uint256 amtB = (uint256(rawB) % (maxBudget / 2)) + 30 ether;
        if (amtA + amtB > maxBudget) {
            amtB = maxBudget - amtA;
        }
        if (amtB == 0) return;

        bytes32 lA = _leaf(pharmacyA, amtA);
        bytes32 lB = _leaf(pharmacyB, amtB);
        bytes32 root = uint256(lA) <= uint256(lB)
            ? keccak256(abi.encodePacked(lA, lB))
            : keccak256(abi.encodePacked(lB, lA));

        vm.prank(council);
        try treasury.proposeRoot(root, amtA + amtB) {
            vm.prank(rootConfirmer);
            treasury.confirmRoot(epoch);
            ghost_publishRootOk += 1;
            epochLeafAmountA[epoch] = amtA;
            epochLeafAmountB[epoch] = amtB;
            epochSiblingForA[epoch] = lB;
            epochSiblingForB[epoch] = lA;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actClaimA() external {
        uint256 epoch = treasury.currentEpoch();
        uint256 amt = epochLeafAmountA[epoch];
        if (amt == 0 || treasury.hasClaimed(epoch, pharmacyA)) return;

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = epochSiblingForA[epoch];
        vm.prank(pharmacyA);
        try treasury.claim(amt, amt, proof) {
            ghost_claimAOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actPartialClaimA() external {
        uint256 epoch = treasury.currentEpoch();
        uint256 amt = epochLeafAmountA[epoch];
        if (amt < 40 ether || treasury.hasClaimed(epoch, pharmacyA)) return;

        uint256 vol = treasury.epochVolume();
        uint256 minVol = treasury.minimumEpochVolume();
        uint256 currentCap = treasury.dailyVolumeCap();
        uint256 targetCap = vol + (amt / 2);
        if (targetCap < minVol) targetCap = minVol;

        // If full leaf still fits under currentCap, ratchet daily cap down temporarily so carriedGross > 0
        if (vol + amt <= currentCap && targetCap < vol + amt && targetCap >= minVol) {
            bytes memory capData = abi.encodeWithSelector(PBMRebateTreasury.updateDailyCap.selector, targetCap);
            _timelockExec(capData);
        }

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = epochSiblingForA[epoch];
        ClaimAuth memory auth = ClaimAuth({
            claimant: pharmacyA,
            recipient: pharmacyA,
            amount: amt,
            eligibleCap: amt,
            deadline: block.timestamp + 1 hours,
            allowPartial: true
        });
        vm.prank(pharmacyA);
        try treasury.claimWithAuthorization(auth, proof, "") returns (uint256, uint256 carriedGross) {
            if (carriedGross > 0) {
                ghost_partialRootClaimOk += 1;
            } else {
                ghost_claimAOk += 1;
            }
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actFlagNormalB() external {
        uint256 epoch = treasury.currentEpoch();
        uint256 amt = epochLeafAmountB[epoch];
        if (amt == 0 || treasury.hasClaimed(epoch, pharmacyB)) return;
        if (treasury.flaggedAmount(epoch, pharmacyB) != 0) return;

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = epochSiblingForB[epoch];
        vm.prank(pharmacyB);
        try treasury.flagClaim(epoch, amt, amt, proof, keccak256("flag-b")) {
            ghost_flagNormalBOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actResolveNormalB(uint8 resolutionSeed) external {
        uint256 curEpoch = treasury.currentEpoch();
        uint256 targetEpoch = type(uint256).max;
        for (uint256 e = curEpoch + 1; e > 0; e--) {
            uint256 idx = e - 1;
            if (treasury.flaggedAmount(idx, pharmacyB) > 0 && !treasury.isExclusionDispute(idx, pharmacyB)) {
                targetEpoch = idx;
                break;
            }
        }
        if (targetEpoch == type(uint256).max) return;

        uint8 maxChoice = treasury.epochRecalled(targetEpoch) ? 3 : 4;
        ITreasuryTypes.DisputeResolution res = ITreasuryTypes.DisputeResolution(resolutionSeed % maxChoice);
        vm.prank(council);
        try treasury.resolveClaim(targetEpoch, pharmacyB, res, keccak256("resolve-b")) {
            ghost_resolveNormalBOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actFlagExclusionC(uint96 rawAmt) external {
        uint256 epoch = treasury.currentEpoch();
        if (treasury.epochMerkleRoot(epoch) == bytes32(0)) return;
        if (treasury.hasClaimed(epoch, pharmacyC) || treasury.flaggedAmount(epoch, pharmacyC) != 0) return;
        if (treasury.disputeUsedInEpoch(epoch, pharmacyC)) return;

        uint256 dailyCap = treasury.dailyVolumeCap();
        uint256 capBound = dailyCap > 500 ether ? 500 ether : dailyCap;
        if (capBound < 20 ether) return;
        uint256 amt = (uint256(rawAmt) % (capBound - 10 ether)) + 10 ether;

        (, uint256 bond, , , , , , , ) = treasury.ring1State(pharmacyC);
        if (bond > 0) {
            if (token.balanceOf(pharmacyC) < bond) return;
            vm.prank(pharmacyC);
            token.approve(address(treasury), bond);
        }

        vm.prank(pharmacyC);
        try treasury.flagExclusion(epoch, amt, keccak256("flag-excl-c")) {
            trackedExclusionBond[epoch][pharmacyC] = bond;
            ghost_flagExclusionCOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actApproveAndResolveExclusionC(uint8 modeSeed) external {
        uint256 curEpoch = treasury.currentEpoch();
        uint256 targetEpoch = type(uint256).max;
        for (uint256 e = curEpoch + 1; e > 0; e--) {
            uint256 idx = e - 1;
            if (treasury.flaggedAmount(idx, pharmacyC) > 0 && treasury.isExclusionDispute(idx, pharmacyC)) {
                targetEpoch = idx;
                break;
            }
        }
        if (targetEpoch == type(uint256).max) return;

        uint8 mode = modeSeed % 3; // 0 = RELEASE_TO_PHARMACY, 1 = RELEASE_PARTIAL, 2 = DISMISS (bond slash)
        if (mode != 2 && !treasury.exclusionApproved(targetEpoch, pharmacyC)) {
            vm.prank(rootConfirmer);
            try treasury.approveExclusionClaim(targetEpoch, pharmacyC) {} catch {}
        }

        ITreasuryTypes.DisputeResolution res = mode == 0
            ? ITreasuryTypes.DisputeResolution.RELEASE_TO_PHARMACY
            : (mode == 1 ? ITreasuryTypes.DisputeResolution.RELEASE_PARTIAL : ITreasuryTypes.DisputeResolution.DISMISS);

        vm.prank(council);
        try treasury.resolveClaim(targetEpoch, pharmacyC, res, keccak256("resolve-excl-c")) {
            trackedExclusionBond[targetEpoch][pharmacyC] = 0;
            if (mode == 0) {
                ghost_resolveExclusionReleaseOk += 1;
            } else if (mode == 1) {
                ghost_resolveExclusionPartialOk += 1;
            } else {
                ghost_resolveExclusionDismissOk += 1;
            }
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actRetractDispute(bool preferExclusion) external {
        uint256 curEpoch = treasury.currentEpoch();
        address claimant = preferExclusion ? pharmacyC : pharmacyB;
        uint256 targetEpoch = type(uint256).max;

        for (uint256 e = curEpoch + 1; e > 0; e--) {
            uint256 idx = e - 1;
            if (treasury.flaggedAmount(idx, claimant) > 0) {
                targetEpoch = idx;
                break;
            }
        }
        if (targetEpoch == type(uint256).max) {
            claimant = preferExclusion ? pharmacyB : pharmacyC;
            for (uint256 e = curEpoch + 1; e > 0; e--) {
                uint256 idx = e - 1;
                if (treasury.flaggedAmount(idx, claimant) > 0) {
                    targetEpoch = idx;
                    break;
                }
            }
        }
        if (targetEpoch == type(uint256).max) return;

        uint256 flaggedAt = treasury.disputeFlaggedTimestamp(targetEpoch, claimant);
        if (block.timestamp < flaggedAt + 30 days) {
            vm.warp(flaggedAt + 30 days + 1);
        }

        vm.prank(claimant);
        try treasury.retractClaimDispute(targetEpoch) {
            trackedExclusionBond[targetEpoch][claimant] = 0;
            ghost_retractDisputeOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actClaimCarried(bool isExclusion) external {
        address claimant = isExclusion ? pharmacyC : pharmacyA;
        (, , , , , uint256 carriedRoot, uint256 carriedExcl, , ) = treasury.ring1State(claimant);
        uint256 owed = isExclusion ? carriedExcl : carriedRoot;
        if (owed == 0) return;

        vm.prank(claimant);
        try treasury.claimCarried(claimant, isExclusion) returns (uint256, uint256) {
            if (isExclusion) {
                ghost_claimCarriedExclusionOk += 1;
            } else {
                ghost_claimCarriedRootOk += 1;
            }
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actRecallStaleCarry() external {
        (, , , , , uint256 carriedRoot, , , ) = treasury.ring1State(pharmacyA);
        if (carriedRoot == 0) return;

        vm.warp(block.timestamp + 180 days + 1);
        vm.prank(council);
        try treasury.recallStaleCarryForward(pharmacyA) {
            ghost_recallStaleCarryOk += 1;
        } catch {}
        _checkPatientFundMonotonic();
    }

    function actFinalizeAndRecall() external {
        uint256 epoch = treasury.currentEpoch();
        if (treasury.epochMerkleRoot(epoch) == bytes32(0)) return;

        vm.warp(block.timestamp + 31 days);
        bool meetsMinimumVolume = treasury.epochVolume() >= treasury.minimumEpochVolume();
        vm.prank(council);
        if (meetsMinimumVolume) {
            try treasury.finalizeEpoch() {
                ghost_finalizeEpochOk += 1;
            } catch {}
        } else {
            try treasury.finalizeStaleEpochForRecall() {
                ghost_finalizeEpochOk += 1;
            } catch {}
        }

        if (treasury.currentEpoch() > epoch && treasury.epochEscrow(epoch) > 0) {
            vm.warp(block.timestamp + 31 days);
            vm.prank(council);
            try treasury.recallUnclaimed(epoch) {
                ghost_recallUnclaimedOk += 1;
            } catch {}
        }
        _checkPatientFundMonotonic();
    }

    function actRatchetHardCapDown(uint64 deltaSeed) external {
        uint256 currentHard = treasury.hardAbsoluteVolumeCap();
        uint256 currentDaily = treasury.dailyVolumeCap();
        if (currentHard <= currentDaily + 1 ether) return;

        uint256 cut = (uint256(deltaSeed) % (currentHard - currentDaily)) + 1;
        uint256 newHard = currentHard - cut;
        if (newHard < currentDaily) newHard = currentDaily;

        bytes memory data = abi.encodeWithSelector(PBMRebateTreasury.reduceHardCap.selector, newHard);
        _timelockExec(data);
        ghost_ratchetHardCapOk += 1;
        _checkPatientFundMonotonic();
    }
}

/**
 * @title TreasurySolvencyInvariant
 * @notice Stateful property invariant tests for PBMRebateTreasury + TreasuryDisputeLib
 *         covering zero-delta solvency, bucket conservation, epoch escrow/recall math,
 *         normal + exclusion dispute accounting, bond conservation, carry-forward
 *         escrow correspondence, and downward-only hard-cap bounds.
 */
contract TreasurySolvencyInvariant {
    PBMRebateTreasury public treasury;
    MockERC20 public token;
    TimelockController public timelock;
    TreasuryFuzzHandler public handler;

    address public council;
    address public rootConfirmer;
    address public guardian;
    address public patientFund;
    address public environmentalFund;
    address public depositor;
    address public pharmacyA;
    address public pharmacyB;
    address public pharmacyC;

    uint256 public constant INITIAL_DAILY_CAP = 100_000 ether;
    uint256 public constant INITIAL_HARD_CAP = INITIAL_DAILY_CAP * 10;
    uint256 public constant MINIMUM_EPOCH_VOLUME = 10 ether;

    address[] private trackedClaimants;
    address[] private targetContractsList;

    function setUp() public {
        council = address(0x1111);
        rootConfirmer = address(0x2222);
        guardian = address(0x3333);
        patientFund = address(0x4444);
        environmentalFund = address(0x5555);
        depositor = address(0x6666);
        pharmacyA = address(0x7777);
        pharmacyB = address(0x8888);
        pharmacyC = address(0x9999);

        token = new MockERC20("Mock DAI", "mDAI", 18);

        address[] memory proposers = new address[](1);
        proposers[0] = council;
        address[] memory executors = new address[](1);
        executors[0] = address(0);

        timelock = new TimelockController(1, proposers, executors, council);

        treasury = new PBMRebateTreasury(
            address(token),
            patientFund,
            environmentalFund,
            INITIAL_DAILY_CAP,
            MINIMUM_EPOCH_VOLUME,
            council,
            rootConfirmer,
            address(timelock),
            guardian
        );

        token.mint(depositor, 10_000_000 ether);
        token.mint(council, 1_000_000 ether);
        token.mint(pharmacyB, 100_000 ether);
        token.mint(pharmacyC, 100_000 ether);

        handler = new TreasuryFuzzHandler(
            treasury,
            token,
            timelock,
            council,
            rootConfirmer,
            depositor,
            pharmacyA,
            pharmacyB,
            pharmacyC
        );

        trackedClaimants.push(pharmacyA);
        trackedClaimants.push(pharmacyB);
        trackedClaimants.push(pharmacyC);
        targetContractsList.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return targetContractsList;
    }

    function invariant_solvencyCheckZeroDelta() public view {
        (bool isSolvent, uint256 delta, uint256 expected, uint256 actual) = treasury.solvencyCheck();
        require(isSolvent && delta == 0 && expected == actual, "Solvency delta mismatch");
    }

    function invariant_bucketConservation() public view {
        uint256 balance = token.balanceOf(address(treasury));
        (, , , uint256 totalBonds, uint256 totalCarried, , , , ) = treasury.ring1State(address(0));
        uint256 sumBuckets = treasury.distributionPool() +
            treasury.governanceReserve() +
            treasury.exclusionRemediationReserve() +
            treasury.accruedPatientFund() +
            totalBonds +
            totalCarried +
            treasury.totalEscrowed() +
            treasury.totalFlaggedNormal();

        require(balance == sumBuckets, "Bucket conservation violated");
    }

    function invariant_totalEscrowMatchesSum() public view {
        uint256 currentEpoch = treasury.currentEpoch();
        uint256 calculatedSum = 0;
        for (uint256 i = 0; i <= currentEpoch; i++) {
            calculatedSum += treasury.epochEscrow(i);
            if (treasury.epochRecalled(i)) {
                require(treasury.epochEscrow(i) == 0, "Non-zero escrow after recall");
            }
        }
        require(treasury.totalEscrowed() == calculatedSum, "Total escrow mismatch");
    }

    function invariant_totalFlaggedNormalMatchesSum() public view {
        uint256 currentEpoch = treasury.currentEpoch();
        uint256 calculatedSum = 0;
        for (uint256 e = 0; e <= currentEpoch; e++) {
            for (uint256 p = 0; p < trackedClaimants.length; p++) {
                address pharmacy = trackedClaimants[p];
                if (!treasury.isExclusionDispute(e, pharmacy)) {
                    calculatedSum += treasury.flaggedAmount(e, pharmacy);
                }
            }
        }
        require(treasury.totalFlaggedNormal() == calculatedSum, "Flagged normal mismatch");
    }

    function invariant_totalFlaggedExclusionMatchesSum() public view {
        uint256 currentEpoch = treasury.currentEpoch();
        uint256 calculatedSum = 0;
        for (uint256 e = 0; e <= currentEpoch; e++) {
            for (uint256 p = 0; p < trackedClaimants.length; p++) {
                address pharmacy = trackedClaimants[p];
                if (treasury.isExclusionDispute(e, pharmacy)) {
                    calculatedSum += treasury.flaggedAmount(e, pharmacy);
                }
            }
        }
        require(treasury.totalFlaggedExclusion() == calculatedSum, "Flagged exclusion mismatch");
    }

    function invariant_totalCarriedRootMatchesSum() public view {
        (, , , , uint256 totalCarried, , , , ) = treasury.ring1State(address(0));
        uint256 calculatedSum = 0;
        for (uint256 p = 0; p < trackedClaimants.length; p++) {
            (, , , , , uint256 carriedRoot, , , ) = treasury.ring1State(trackedClaimants[p]);
            calculatedSum += carriedRoot;
        }
        require(totalCarried == calculatedSum, "Total carried root mismatch");
    }

    function invariant_totalExclusionBondsMatchesTracked() public view {
        (, , , uint256 totalBonds, , , , , ) = treasury.ring1State(address(0));
        uint256 currentEpoch = treasury.currentEpoch();
        uint256 calculatedSum = 0;
        for (uint256 e = 0; e <= currentEpoch; e++) {
            for (uint256 p = 0; p < trackedClaimants.length; p++) {
                calculatedSum += handler.trackedExclusionBond(e, trackedClaimants[p]);
            }
        }
        require(totalBonds == calculatedSum, "Total exclusion bonds mismatch");
    }

    function invariant_capHierarchyAndPatientFundSink() public view {
        uint256 dailyCap = treasury.dailyVolumeCap();
        uint256 hardCap = treasury.hardAbsoluteVolumeCap();
        require(dailyCap >= treasury.minimumEpochVolume(), "Daily cap below minimum");
        require(dailyCap <= hardCap, "Daily cap exceeds hard cap");
        require(hardCap <= INITIAL_HARD_CAP, "Hard cap increased past deployment ceiling");
        require(!handler.patientFundMonotonicBroken(), "Patient fund balance decreased");
    }

    function invariant_ghostAccountingCorrespondence() public view {
        require(treasury.rebateDepositCount() == handler.ghost_depositOk(), "Deposit count != ghost_depositOk");
        require(treasury.currentEpoch() == handler.ghost_finalizeEpochOk(), "Epoch != ghost_finalizeEpochOk");
        require(
            (treasury.hardAbsoluteVolumeCap() < INITIAL_HARD_CAP) == (handler.ghost_ratchetHardCapOk() > 0),
            "Hard-cap ratchet state != ghost_ratchetHardCapOk"
        );
    }

    function _assertAllInvariants() internal view {
        invariant_solvencyCheckZeroDelta();
        invariant_bucketConservation();
        invariant_totalEscrowMatchesSum();
        invariant_totalFlaggedNormalMatchesSum();
        invariant_totalFlaggedExclusionMatchesSum();
        invariant_totalCarriedRootMatchesSum();
        invariant_totalExclusionBondsMatchesTracked();
        invariant_capHierarchyAndPatientFundSink();
        invariant_ghostAccountingCorrespondence();
    }

    function testFuzz_ghostCounterPathCoverage(
        uint96 rawA,
        uint96 rawB,
        uint8 resSeed,
        uint64 capSeed
    ) public {
        // Epoch 0: deposit, configure exclusion bond + bounded reserve (70 ether), publish root, claim A,
        //          flag & resolve normal B, flag & RELEASE_TO_PHARMACY exclusion C (30 ether, bond refund; 40 ether reserve left)
        handler.actDeposit(uint96(5_000 ether));
        handler.actConfigureBondAndFundExclusion(uint96(5 ether), uint96(50 ether));
        handler.actPublishTwoLeafRoot(uint96((uint256(rawA) % 400 ether) + 60 ether), uint96((uint256(rawB) % 400 ether) + 60 ether));
        handler.actClaimA();
        handler.actFlushPatientFund();
        handler.actFlagNormalB();
        _assertAllInvariants();
        handler.actResolveNormalB(resSeed);
        handler.actFlagExclusionC(uint96(20 ether));
        _assertAllInvariants();
        handler.actApproveAndResolveExclusionC(0); // RELEASE_TO_PHARMACY (bond refund)
        handler.actFinalizeAndRecall();

        // Epoch 1: exclusion DISMISS (bond slash to accruedPatientFund) + 30d normal dispute retraction
        handler.actDeposit(uint96(5_000 ether));
        handler.actPublishTwoLeafRoot(uint96((uint256(rawA) % 400 ether) + 80 ether), uint96((uint256(rawB) % 400 ether) + 80 ether));
        handler.actFlagExclusionC(uint96(100 ether));
        handler.actApproveAndResolveExclusionC(2); // DISMISS (bond slash)
        handler.actFlagNormalB();
        handler.actRetractDispute(false); // 30d timeout retraction on normal dispute
        handler.actFinalizeAndRecall();

        // Epoch 2: RELEASE_PARTIAL exclusion (110 ether vs 40 ether reserve -> 40 paid, 70 carriedExclusion)
        //          then partial root claim A (tightens daily cap to ~205 ether -> creates carriedRoot > 0)
        handler.actDeposit(uint96(5_000 ether));
        handler.actPublishTwoLeafRoot(uint96(300 ether), uint96(300 ether));
        handler.actFlagExclusionC(uint96(100 ether));
        handler.actApproveAndResolveExclusionC(1); // RELEASE_PARTIAL (bond refund + exclusion carry)
        handler.actPartialClaimA(); // tightens daily cap -> creates carriedRoot > 0 for pharmacyA
        handler.actFinalizeAndRecall();

        // Epoch 3: settle carried root + carried exclusion, publish root so epoch finalizes cleanly to Epoch 4
        handler.actDeposit(uint96(5_000 ether));
        handler.actConfigureBondAndFundExclusion(uint96(5 ether), uint96(500 ether));
        handler.actClaimCarried(false);
        handler.actClaimCarried(true);
        handler.actPublishTwoLeafRoot(uint96(60 ether), uint96(60 ether));
        handler.actFinalizeAndRecall();

        // Epoch 4: create a fresh root carry in a clean epoch, then recall stale carry after 180d + hard-cap ratchet
        handler.actPublishTwoLeafRoot(uint96(60 ether), uint96(60 ether));
        handler.actPartialClaimA();
        handler.actRecallStaleCarry();
        handler.actRatchetHardCapDown(capSeed);

        require(handler.ghost_depositOk() >= 4, "deposit ghost not exercised");
        require(handler.ghost_fundExclusionOk() >= 2, "fundExclusion ghost not exercised");
        require(handler.ghost_publishRootOk() >= 5, "publishRoot ghost not exercised");
        require(handler.ghost_claimAOk() >= 1, "claimA ghost not exercised");
        require(handler.ghost_partialRootClaimOk() >= 2, "partialRootClaim ghost not exercised");
        require(handler.ghost_claimCarriedRootOk() >= 1, "claimCarriedRoot ghost not exercised");
        require(handler.ghost_claimCarriedExclusionOk() >= 1, "claimCarriedExclusion ghost not exercised");
        require(handler.ghost_recallStaleCarryOk() >= 1, "recallStaleCarry ghost not exercised");
        require(handler.ghost_flagNormalBOk() >= 2, "flagNormalB ghost not exercised");
        require(handler.ghost_resolveNormalBOk() >= 1, "resolveNormalB ghost not exercised");
        require(handler.ghost_flagExclusionCOk() >= 3, "flagExclusionC ghost not exercised");
        require(handler.ghost_resolveExclusionReleaseOk() >= 1, "resolveExclusionRelease ghost not exercised");
        require(handler.ghost_resolveExclusionPartialOk() >= 1, "resolveExclusionPartial ghost not exercised");
        require(handler.ghost_resolveExclusionDismissOk() >= 1, "resolveExclusionDismiss ghost not exercised");
        require(handler.ghost_retractDisputeOk() >= 1, "retractDispute ghost not exercised");
        require(handler.ghost_flushPatientFundOk() >= 1, "flushPatientFund ghost not exercised");
        require(handler.ghost_finalizeEpochOk() >= 4, "finalizeEpoch ghost not exercised");
        require(handler.ghost_recallUnclaimedOk() >= 1, "recallUnclaimed ghost not exercised");
        require(handler.ghost_ratchetHardCapOk() >= 1, "ratchetHardCap ghost not exercised");

        _assertAllInvariants();
    }
}
