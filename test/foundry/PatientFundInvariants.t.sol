// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "../../contracts/PatientFundParticipatoryBudgeting.sol";
import "../../contracts/mocks/MockERC20.sol";

interface VmPB {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
}

/**
 * @title PatientFundFuzzHandler
 * @notice Bounded stateful action handler driving multi-round matching pools,
 *         external patient-fund routing, squared-vote allocations, zero-vote
 *         recycling, 90-day grace reclaims, and underfunded solvency debt tracking.
 */
contract PatientFundFuzzHandler {
    VmPB private constant vm = VmPB(address(uint160(uint256(keccak256("hevm cheat code")))));

    PatientFundParticipatoryBudgeting public immutable pb;
    MockERC20 public immutable token;

    address public immutable council;
    address public immutable patientSink;
    address public immutable voterA;
    address public immutable voterB;
    address public immutable projectRecipientA;
    address public immutable projectRecipientB;

    bool public underfundedDebtDecreased;
    bool public zeroVoteCouncilLeakDetected;
    uint256 public cumulativeFreshCouncilContributed;
    uint256 public cumulativeCouncilRefunded;

    // Ghost counters tracking non-reverting handler completions
    uint256 public ghost_startRoundOk;
    uint256 public ghost_routePatientFundsOk;
    uint256 public ghost_topUpSolvencyOk;
    uint256 public ghost_claimSubordinatedOk;
    uint256 public ghost_castVoteOk;
    uint256 public ghost_depletionOk;
    uint256 public ghost_finalizeRoundOk;
    uint256 public ghost_claimFullOk;
    uint256 public ghost_claimPartialOk;
    uint256 public ghost_reclaimOk;

    mapping(uint256 => uint256) public lastObservedRoundDeficit;

    constructor(
        PatientFundParticipatoryBudgeting _pb,
        MockERC20 _token,
        address _council,
        address _patientSink,
        address _voterA,
        address _voterB,
        address _projectRecipientA,
        address _projectRecipientB
    ) {
        pb = _pb;
        token = _token;
        council = _council;
        patientSink = _patientSink;
        voterA = _voterA;
        voterB = _voterB;
        projectRecipientA = _projectRecipientA;
        projectRecipientB = _projectRecipientB;
    }

    function _recordRoundDeficitMonotonic(uint256 roundId) internal {
        if (roundId == 0) return;
        uint256 currentDeficit = pb.roundDeficit(roundId);
        if (currentDeficit < lastObservedRoundDeficit[roundId]) {
            underfundedDebtDecreased = true;
        }
        lastObservedRoundDeficit[roundId] = currentDeficit;
    }

    function actStartRound(uint96 rawMatchingPool) external {
        uint256 current = pb.currentRound();
        if (current > 0) {
            (, PatientFundParticipatoryBudgeting.RoundState state, , , , ) = pb.rounds(current);
            if (state != PatientFundParticipatoryBudgeting.RoundState.Finalized) return;
        }

        uint256 freshAmount = (uint256(rawMatchingPool) % 25_000 ether) + 10 ether;
        if (token.balanceOf(council) < freshAmount) return;

        vm.prank(council);
        token.approve(address(pb), freshAmount);
        vm.prank(council);
        try pb.startRound(freshAmount) {
            ghost_startRoundOk += 1;
            cumulativeFreshCouncilContributed += freshAmount;
            uint256 nextRound = pb.currentRound();
            vm.prank(council);
            pb.registerProject(nextRound, "Community Insulin Access", projectRecipientA);
            vm.prank(council);
            pb.registerProject(nextRound, "Mobile Rural Clinic", projectRecipientB);
            vm.prank(council);
            pb.registerVoter(nextRound, voterA, true);
            vm.prank(council);
            pb.registerVoter(nextRound, voterB, true);
            _recordRoundDeficitMonotonic(nextRound);
        } catch {}
    }

    function actRouteExternalPatientFunds(uint96 rawAmount) external {
        uint256 amount = (uint256(rawAmount) % 10_000 ether) + 1 ether;
        if (token.balanceOf(patientSink) < amount) return;

        vm.prank(patientSink);
        token.transfer(address(pb), amount);
        pb.refreshSolvencyDebt();
        ghost_routePatientFundsOk += 1;
        _recordRoundDeficitMonotonic(pb.currentRound());
    }

    function actTopUpSolvency(uint96 rawAmount, bool fundSubordinated) external {
        uint256 amount = (uint256(rawAmount) % 10_000 ether) + 1 ether;
        if (token.balanceOf(council) < amount) return;

        uint256 roundId = pb.currentRound();
        vm.prank(council);
        token.approve(address(pb), amount);
        vm.prank(council);
        try pb.topUpSolvency(amount, roundId, fundSubordinated) {
            ghost_topUpSolvencyOk += 1;
            _recordRoundDeficitMonotonic(roundId);
        } catch {}
    }

    function actClaimSubordinatedCouncilRefund() external {
        uint256 beforeBal = token.balanceOf(council);
        vm.prank(council);
        try pb.claimSubordinatedCouncilRefund() {
            uint256 afterBal = token.balanceOf(council);
            if (afterBal > beforeBal) {
                ghost_claimSubordinatedOk += 1;
                cumulativeCouncilRefunded += (afterBal - beforeBal);
            }
            if (cumulativeCouncilRefunded > cumulativeFreshCouncilContributed) {
                zeroVoteCouncilLeakDetected = true;
            }
        } catch {}
    }

    function actCastVotes(uint8 voteMask) external {
        uint256 roundId = pb.currentRound();
        if (roundId == 0) return;
        (, PatientFundParticipatoryBudgeting.RoundState state, uint256 projectCount, , , ) = pb.rounds(roundId);
        if (state != PatientFundParticipatoryBudgeting.RoundState.Active || projectCount < 2) return;

        if ((voteMask & 1) != 0 && !pb.hasVoted(roundId, voterA, 0)) {
            vm.prank(voterA);
            try pb.castVote(roundId, 0) {
                ghost_castVoteOk += 1;
            } catch {}
        }
        if ((voteMask & 2) != 0 && !pb.hasVoted(roundId, voterA, 1)) {
            vm.prank(voterA);
            try pb.castVote(roundId, 1) {
                ghost_castVoteOk += 1;
            } catch {}
        }
        if ((voteMask & 4) != 0 && !pb.hasVoted(roundId, voterB, 0)) {
            vm.prank(voterB);
            try pb.castVote(roundId, 0) {
                ghost_castVoteOk += 1;
            } catch {}
        }
    }

    function actSimulateUnderfundedDepletion(uint64 rawBurn) external {
        uint256 bal = token.balanceOf(address(pb));
        if (bal <= 1 ether) return;

        uint256 burnAmount = (uint256(rawBurn) % (bal / 2)) + 1;
        uint256 debtBefore = pb.totalDebt();
        uint256 shortfallBefore = pb.currentSolvencyShortfall();

        token.burn(address(pb), burnAmount);
        uint256 debtAfter = pb.refreshSolvencyDebt();
        ghost_depletionOk += 1;

        if (shortfallBefore > 0 && debtAfter < debtBefore) {
            underfundedDebtDecreased = true;
        }
        _recordRoundDeficitMonotonic(pb.currentRound());
    }

    function actFinalizeRound() external {
        uint256 roundId = pb.currentRound();
        if (roundId == 0) return;
        (, PatientFundParticipatoryBudgeting.RoundState state, , , uint256 freshMatchingPool, ) = pb.rounds(roundId);
        if (state != PatientFundParticipatoryBudgeting.RoundState.Active) return;

        uint256 councilBefore = token.balanceOf(council);
        vm.prank(council);
        try pb.finalizeRound(roundId) {
            ghost_finalizeRoundOk += 1;
            uint256 councilAfter = token.balanceOf(council);
            uint256 refundedCouncil = councilAfter >= councilBefore ? councilAfter - councilBefore : 0;
            cumulativeCouncilRefunded += refundedCouncil;
            if (refundedCouncil > freshMatchingPool || cumulativeCouncilRefunded > cumulativeFreshCouncilContributed) {
                zeroVoteCouncilLeakDetected = true;
            }
            _recordRoundDeficitMonotonic(roundId);
        } catch {}
    }

    function actClaimOrReclaim(uint8 roundSeed, uint8 projectSeed, bool reclaimAfterGrace, bool partialMode) external {
        uint256 maxRound = pb.currentRound();
        if (maxRound == 0) return;

        uint256 roundId = (uint256(roundSeed) % maxRound) + 1;
        (, PatientFundParticipatoryBudgeting.RoundState state, uint256 projectCount, , , ) = pb.rounds(roundId);
        if (state != PatientFundParticipatoryBudgeting.RoundState.Finalized || projectCount == 0) return;

        uint256 projectId = uint256(projectSeed) % projectCount;
        if (pb.roundProjectShares(roundId, projectId) == 0) return;

        if (reclaimAfterGrace) {
            vm.warp(block.timestamp + 91 days);
            vm.prank(council);
            try pb.reclaimUnclaimedMatchShare(roundId, projectId) {
                ghost_reclaimOk += 1;
                _recordRoundDeficitMonotonic(roundId);
            } catch {}
        } else if (partialMode) {
            try pb.claimMatchSharePartial(roundId, projectId) {
                ghost_claimPartialOk += 1;
                _recordRoundDeficitMonotonic(roundId);
            } catch {}
        } else {
            try pb.claimMatchShare(roundId, projectId) {
                ghost_claimFullOk += 1;
                _recordRoundDeficitMonotonic(roundId);
            } catch {}
        }
    }
}

/**
 * @title PatientFundInvariants
 * @notice Stateful property invariant tests for PatientFundParticipatoryBudgeting.
 *         Verifies balance reserves, solvency debt non-negativity, senior patient-liquidity
 *         isolation from subordinated council refunds, zero-vote patient-fund retention,
 *         and non-zero ghost-counter reachability across all handler paths.
 */
contract PatientFundInvariants {
    PatientFundParticipatoryBudgeting public pb;
    MockERC20 public token;
    PatientFundFuzzHandler public handler;

    address public council;
    address public guardian;
    address public patientSink;
    address public voterA;
    address public voterB;
    address public projectRecipientA;
    address public projectRecipientB;

    address[] private targetContractsList;

    function setUp() public {
        council = address(0xA111);
        guardian = address(0xA222);
        patientSink = address(0xA333);
        voterA = address(0xA444);
        voterB = address(0xA555);
        projectRecipientA = address(0xA666);
        projectRecipientB = address(0xA777);

        token = new MockERC20("Mock USDC", "mUSDC", 18);
        pb = new PatientFundParticipatoryBudgeting(address(token), council, guardian);

        token.mint(council, 10_000_000 ether);
        token.mint(patientSink, 5_000_000 ether);

        handler = new PatientFundFuzzHandler(
            pb,
            token,
            council,
            patientSink,
            voterA,
            voterB,
            projectRecipientA,
            projectRecipientB
        );

        targetContractsList.push(address(handler));
    }

    function targetContracts() public view returns (address[] memory) {
        return targetContractsList;
    }

    // Invariant 1: Total recorded debt tracks current shortfall and never decreases during depletion
    function invariant_total_debt_non_negative() public view {
        require(!handler.underfundedDebtDecreased(), "Solvency debt decreased during depletion");
        require(pb.totalDebt() == pb.currentSolvencyShortfall(), "Synced debt diverges from shortfall");
    }

    // Invariant 2: Patient-available balance plus recorded solvency debt covers all senior obligations
    function invariant_balance_covers_shares_or_debt() public view {
        uint256 rawBalance = token.balanceOf(address(pb));
        uint256 subClaimable = pb.claimableSubordinatedRefund();
        uint256 patientAvailable = rawBalance > subClaimable ? rawBalance - subClaimable : 0;
        uint256 recordedDebt = pb.totalDebt();
        require(subClaimable <= pb.subordinatedCouncilRefund(), "Claimable exceeds total subordinated");
        require(
            patientAvailable + recordedDebt >= pb.totalUnclaimedShares(),
            "Patient balance + debt below unclaimed shares"
        );
        require(
            patientAvailable + recordedDebt >= pb.requiredSolvencyBalance(),
            "Patient balance + debt below required solvency balance"
        );
    }

    // Invariant 3: Recycled and externally routed patient funds never leak to council (including subordinated claims)
    function invariant_zero_vote_recycled_funds_stay_in_sink() public view {
        require(!handler.zeroVoteCouncilLeakDetected(), "Council refund exceeded fresh contribution");
        require(
            handler.cumulativeCouncilRefunded() + pb.subordinatedCouncilRefund()
                <= handler.cumulativeFreshCouncilContributed(),
            "Council refunded + subordinated exceeds cumulative fresh pool"
        );
    }

    // Invariant 4: Successful startRound/finalizeRound ghost counters match on-chain round progression
    function invariant_ghostRoundCorrespondence() public view {
        require(pb.currentRound() == handler.ghost_startRoundOk(), "Ghost startRound count mismatch");
        require(handler.ghost_finalizeRoundOk() <= handler.ghost_startRoundOk(), "Finalized exceeds started");
    }

    // Fuzz proof that try/catch handler actions genuinely execute without silently swallowing reverts
    function testFuzz_ghostCounterPathCoverage(uint64 rawPool, uint64 rawExtra) public {
        handler.actStartRound(rawPool);
        handler.actCastVotes(3);
        handler.actFinalizeRound();

        handler.actSimulateUnderfundedDepletion(type(uint64).max);
        handler.actClaimOrReclaim(0, 0, false, true);

        while (pb.currentSolvencyShortfall() > 0) {
            handler.actTopUpSolvency(type(uint96).max, false);
        }

        handler.actStartRound(rawExtra);
        handler.actCastVotes(1);
        handler.actFinalizeRound();

        handler.actClaimOrReclaim(0, 1, true, false);
        if (pb.roundProjectShares(1, 0) > 0) {
            handler.actClaimOrReclaim(0, 0, false, false);
        }
        handler.actClaimOrReclaim(1, 0, false, false);
        handler.actRouteExternalPatientFunds(rawExtra);

        // Zero-vote round under depletion exercises subordinated refund accounting
        handler.actStartRound(100 ether);
        handler.actSimulateUnderfundedDepletion(type(uint64).max);
        handler.actFinalizeRound();
        while (pb.currentSolvencyShortfall() > 0) {
            handler.actTopUpSolvency(type(uint96).max, false);
        }
        require(pb.claimableSubordinatedRefund() == 0, "Patient-bound topUp leaked into subordinated refund");
        handler.actTopUpSolvency(type(uint96).max, true);
        require(pb.claimableSubordinatedRefund() > 0, "Opt-in topUp did not unlock subordinated refund");
        handler.actClaimSubordinatedCouncilRefund();
        require(handler.ghost_claimSubordinatedOk() >= 1, "Subordinated refund claim did not succeed");

        require(handler.ghost_startRoundOk() >= 3, "startRound ghost not exercised");
        require(handler.ghost_castVoteOk() >= 3, "castVote ghost not exercised");
        require(handler.ghost_finalizeRoundOk() >= 3, "finalizeRound ghost not exercised");
        require(handler.ghost_depletionOk() >= 2, "depletion ghost not exercised");
        require(handler.ghost_claimPartialOk() >= 1, "partial claim ghost not exercised");
        require(handler.ghost_topUpSolvencyOk() >= 1, "topUpSolvency ghost not exercised");
        require(handler.ghost_reclaimOk() >= 1, "reclaim ghost not exercised");
        require(handler.ghost_claimFullOk() >= 1, "full claim ghost not exercised");
        require(handler.ghost_routePatientFundsOk() >= 1, "routePatientFunds ghost not exercised");

        invariant_total_debt_non_negative();
        invariant_balance_covers_shares_or_debt();
        invariant_zero_vote_recycled_funds_stay_in_sink();
        invariant_ghostRoundCorrespondence();
    }
}
