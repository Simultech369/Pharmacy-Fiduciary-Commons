// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import { TreasuryVerifier } from "./TreasuryVerifier.sol";

/**
 * @title  ITreasuryTypes
 * @notice Shared custom errors, events, and enums inherited by PBMRebateTreasury
 *         and referenced by TreasuryDisputeLib so external ABI selectors, custom
 *         errors, and log signatures remain 100% identical after EIP-170 splitting.
 */
interface ITreasuryTypes {
    enum DisputeResolution {
        RELEASE_TO_PHARMACY,
        SEND_TO_PATIENT_FUND,
        DISMISS,
        DISMISS_RESTORE_CLAIM,
        RELEASE_PARTIAL
    }

    error ZeroAmount();
    error InvalidSource();
    error InvalidAddress();
    error ZeroCap();
    error Sanctioned();
    error AlreadyClaimed();
    error NoRootForEpoch();
    error InvalidProof();
    error PharmacyCapExceeded();
    error DailyCapExceeded();
    error HardCapExceeded();
    error RootTotalExceeded();
    error DistributionPoolDepleted();
    error RootAlreadyLive();
    error ProposalPendingOrNotExpired();
    error InvalidRoot();
    error ZeroTotal();
    error InsufficientDistributionPool();
    error InsufficientExclusionReserve();
    error WrongEpoch();
    error NoPendingRoot();
    error ProposalExpired();
    error NotExpired();
    error CanOnlyReduce();
    error BelowDailyCap();
    error ExceedsHardCap();
    error NoFlaggedClaim();
    error CanOnlyFlagCurrentEpoch();
    error AlreadyFlagged();
    error EpochNotFinalized();
    error AlreadyRecalled();
    error NoRootPublished();
    error RecallDelayNotElapsed();
    error NothingToRecall();
    error ExceedsReserve();
    error NoETH();
    error ETHTransferFailed();
    error ETHNotAccepted();
    error NoFallback();
    error CannotSweepPayoutToken();
    error OutOfRange();
    error EpochTooShort();
    error EpochVolumeTooLow();
    error EpochVolumeMeetsMinimum();
    error RecoveryDelayNotElapsed();
    error GuardianMustDifferFromCouncil();
    error RootConfirmerMustDifferFromCouncil();
    error NotSanctioned();
    error ExclusionApprovalRequired();
    error NotExclusionDispute();
    error InvalidExclusionResolution();
    error MinimumEpochVolumeExceedsDailyCap();
    error GovernanceRoleSeparationViolation();
    error ZeroEvidenceHash();
    error DisputeTimeoutNotElapsed();
    error TokenTransferAmountMismatch(uint256 expected, uint256 actual);
    error TokenTransferFailed();
    error DepositBelowMinimum();
    error DisputeAlreadyUsedInEpoch();
    error ExclusionCredentialRequired();
    error ExclusionBondTooHigh();
    error AuthorizationExpired();
    error InvalidSignature();
    error InvalidAppealReason();
    error AppealAlreadyPending();
    error InvalidDisputeResolution();
    error NothingToCarrySettle();
    error CarryEpochNotAdvanced();

    event RebateDeposited(
        uint256 indexed depositId,
        address indexed depositor,
        uint256 amount,
        uint256 distributionAmount,
        uint256 governanceAmount,
        string source
    );
    event RootProposed(
        uint256 indexed epoch,
        bytes32 indexed root,
        uint256 total,
        address indexed proposer,
        uint256 expiresAt
    );
    event RootConfirmed(
        uint256 indexed epoch,
        bytes32 indexed root,
        uint256 total,
        address indexed confirmer
    );
    event RootProposalExpired(uint256 indexed epoch);
    event Claimed(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 grossAmount,
        uint256 netToPharmacy,
        uint256 patientShare
    );
    event ClaimRouted(
        uint256 indexed epoch,
        address indexed claimant,
        address indexed recipient,
        uint256 netToPharmacy
    );
    event PatientFundAccrued(uint256 indexed epoch, uint256 amount);
    event PatientFundWithdrawn(address indexed recipient, uint256 amount, address indexed caller);
    event EpochFinalized(uint256 indexed epoch, uint256 totalVolume, uint256 remainingEscrow, uint256 timestamp);
    event StaleEpochFinalizedForRecall(uint256 indexed epoch, uint256 totalVolume, uint256 remainingEscrow, uint256 timestamp);
    event EpochStarted(uint256 indexed epoch, uint256 timestamp);
    event HardCapReduced(uint256 indexed oldCap, uint256 indexed newCap);
    event DailyCapUpdated(uint256 indexed oldCap, uint256 indexed newCap);
    event PatientClaimBPUpdated(uint256 indexed oldBP, uint256 indexed newBP);
    event GovernanceBPUpdated(uint256 indexed oldBP, uint256 indexed newBP);
    event AntiSpamConfigured(uint256 minDeposit, uint256 bondAmount, bool requireCredential);
    event TrustedCredentialIssuerUpdated(address indexed issuer, bool status);
    event SanctionUpdated(address indexed account, bool status, string reason);
    event SanctionAppealed(address indexed account, string reason, bytes32 indexed evidenceHash);
    event EpochRecalled(uint256 indexed epoch, uint256 amount);
    event ClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash);
    event ExclusionClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash);
    event ExclusionClaimApproved(uint256 indexed epoch, address indexed pharmacy, uint256 amount, address approver);
    event ClaimDisputeRetracted(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 amount,
        bool isExclusion,
        bool epochWasRecalled
    );
    event ClaimResolved(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 amount,
        DisputeResolution resolution,
        bool isExclusion,
        bytes32 indexed evidenceHash
    );
    event PartialSettlementRecorded(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 paidGross,
        uint256 carriedGross,
        bool isExclusion
    );
    event CarriedSettlementPaid(
        uint256 indexed epoch,
        address indexed pharmacy,
        address indexed recipient,
        uint256 paidGross,
        uint256 remainingCarry,
        bool isExclusion
    );
    event StaleCarryForwardRecalled(address indexed pharmacy, uint256 amount);
    event GovernanceReserveWithdrawn(address indexed recipient, uint256 amount);
    event StaleDistributionPoolRecovered(address indexed recipient, uint256 amount);
    event ExclusionRemediationFunded(address indexed funder, uint256 amount);
    event StaleUnrootedEpochSkipped(uint256 indexed skippedEpoch, address indexed executor, uint256 timestamp);
    event Sweep(address indexed tokenAddr, address indexed recipient, uint256 amount);
    event EnvironmentalFundUpdated(address indexed oldFund, address indexed newFund);
}

/**
 * @notice Custody-local dispute and epoch accounting fields shared between PBMRebateTreasury
 *         and its compile-time linked TreasuryDisputeLib. Stored inside PBMRebateTreasury so
 *         solvencyCheck() and single-contract token custody remain 100% atomic.
 */
struct DisputeLedgerStore {
    uint256 patientClaimBP;
    uint256 exclusionRemediationReserve;
    uint256 accruedPatientFund;
    uint256 totalExclusionBonds;
    uint256 totalEscrowed;
    uint256 totalFlaggedNormal;
    uint256 totalFlaggedExclusion;
    uint256 dailyVolumeCap;
    uint256 hardAbsoluteVolumeCap;
    uint256 currentEpoch;
    uint256 epochVolume;
    uint256 exclusionDisputeBond;
    bool requireExclusionCredential;
    mapping(uint256 => bytes32) epochMerkleRoot;
    mapping(uint256 => uint256) epochRootTotal;
    mapping(uint256 => uint256) epochClaimedTotal;
    mapping(uint256 => uint256) epochRootClaimedTotal;
    mapping(uint256 => uint256) epochExclusionPaidTotal;
    mapping(uint256 => bool) epochRecalled;
    mapping(uint256 => mapping(address => bool)) hasClaimed;
    mapping(uint256 => mapping(address => uint256)) pharmacyClaimedThisEpoch;
    mapping(uint256 => uint256) epochEscrow;
    mapping(uint256 => mapping(address => bool)) isExclusionDispute;
    mapping(address => bool) sanctioned;
    mapping(address => uint256) authNonces;
    mapping(address => bool) trustedCredentialIssuers;
    mapping(uint256 => mapping(address => uint256)) flaggedAmount;
    mapping(uint256 => mapping(address => uint256)) disputeFlaggedTimestamp;
    mapping(uint256 => mapping(address => bool)) exclusionApproved;
    mapping(uint256 => mapping(address => bool)) disputeUsedInEpoch;
    mapping(uint256 => mapping(address => uint256)) exclusionBonds;
    mapping(address => uint256) carriedExclusionAmount;
    mapping(address => uint256) carriedExclusionEpoch;
}

/**
 * @title  TreasuryDisputeLib
 * @author Pharmacy Fiduciary Commons
 * @notice Stateless, deploy-time immutably linked library encapsulating cold-path dispute
 *         validation and accounting transitions for PBMRebateTreasury.
 * @dev    Performs zero ERC-20 transfers directly: all inbound bond pulls (_pullExactTokens)
 *         and outbound payouts (_safeTransfer) execute in PBMRebateTreasury under nonReentrant
 *         after library Checks-Effects-Events complete.
 */
library TreasuryDisputeLib {
    uint256 private constant BP_DENOM = 10_000;
    uint256 private constant DISPUTE_TIMEOUT = 30 days;

    // Matching event declarations for Solidity 0.8.20 DELEGATECALL emission
    event PatientFundAccrued(uint256 indexed epoch, uint256 amount);
    event ClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash);
    event ExclusionClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash);
    event ExclusionClaimApproved(uint256 indexed epoch, address indexed pharmacy, uint256 amount, address approver);
    event ClaimDisputeRetracted(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 amount,
        bool isExclusion,
        bool epochWasRecalled
    );
    event ClaimResolved(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 amount,
        ITreasuryTypes.DisputeResolution resolution,
        bool isExclusion,
        bytes32 indexed evidenceHash
    );
    event PartialSettlementRecorded(
        uint256 indexed epoch,
        address indexed pharmacy,
        uint256 paidGross,
        uint256 carriedGross,
        bool isExclusion
    );

    function flagClaim(
        DisputeLedgerStore storage s,
        TreasuryVerifier verifier,
        address caller,
        uint256 epoch,
        uint256 amount,
        uint256 eligibleCap,
        bytes32[] calldata proof,
        bytes32 evidenceHash
    ) external {
        if (evidenceHash == bytes32(0)) revert ITreasuryTypes.ZeroEvidenceHash();
        if (epoch != s.currentEpoch) revert ITreasuryTypes.CanOnlyFlagCurrentEpoch();
        if (s.sanctioned[caller]) revert ITreasuryTypes.Sanctioned();
        if (amount == 0) revert ITreasuryTypes.ZeroAmount();
        if (s.hasClaimed[epoch][caller]) revert ITreasuryTypes.AlreadyClaimed();
        if (s.flaggedAmount[epoch][caller] != 0) revert ITreasuryTypes.AlreadyFlagged();
        if (s.disputeUsedInEpoch[epoch][caller]) revert ITreasuryTypes.DisputeAlreadyUsedInEpoch();
        if (s.epochEscrow[epoch] < amount) revert ITreasuryTypes.DistributionPoolDepleted();

        bytes32 root = s.epochMerkleRoot[epoch];
        if (root == bytes32(0)) revert ITreasuryTypes.NoRootForEpoch();
        if (!verifier.verifyMerkleLeaf(root, caller, amount, eligibleCap, proof)) {
            revert ITreasuryTypes.InvalidProof();
        }
        if (s.pharmacyClaimedThisEpoch[epoch][caller] + amount > eligibleCap) {
            revert ITreasuryTypes.PharmacyCapExceeded();
        }
        uint256 newRootClaimed = s.epochRootClaimedTotal[epoch] + amount;
        if (newRootClaimed > s.epochRootTotal[epoch]) revert ITreasuryTypes.RootTotalExceeded();

        uint256 newVolume = s.epochVolume + amount;
        if (newVolume > s.dailyVolumeCap) revert ITreasuryTypes.DailyCapExceeded();
        if (newVolume > s.hardAbsoluteVolumeCap) revert ITreasuryTypes.HardCapExceeded();

        s.disputeUsedInEpoch[epoch][caller] = true;
        s.hasClaimed[epoch][caller] = true;
        s.pharmacyClaimedThisEpoch[epoch][caller] += amount;
        s.epochVolume = newVolume;
        s.epochClaimedTotal[epoch] += amount;
        s.epochRootClaimedTotal[epoch] = newRootClaimed;
        s.flaggedAmount[epoch][caller] = amount;
        s.disputeFlaggedTimestamp[epoch][caller] = block.timestamp;
        s.epochEscrow[epoch] -= amount;
        s.totalEscrowed -= amount;
        s.totalFlaggedNormal += amount;

        emit ClaimFlagged(epoch, caller, amount, evidenceHash);
    }

    function validateExclusionFlag(
        DisputeLedgerStore storage s,
        address caller,
        uint256 epoch,
        uint256 amount,
        bytes32 evidenceHash
    ) external view returns (uint256 bond) {
        bond = s.exclusionDisputeBond;
        if (bond == 0 && s.requireExclusionCredential) {
            revert ITreasuryTypes.ExclusionCredentialRequired();
        }
        _validateExclusionFlag(s, epoch, caller, amount, evidenceHash);
    }

    function commitExclusionFlag(
        DisputeLedgerStore storage s,
        address caller,
        uint256 epoch,
        uint256 amount,
        bytes32 evidenceHash,
        uint256 bond
    ) external {
        _commitExclusionFlag(s, epoch, caller, amount, evidenceHash, bond);
    }

    function flagExclusionWithCredential(
        DisputeLedgerStore storage s,
        TreasuryVerifier verifier,
        address caller,
        uint256 epoch,
        uint256 amount,
        bytes32 evidenceHash,
        address issuer,
        uint256 deadline,
        bytes calldata issuerSignature
    ) external {
        if (!s.trustedCredentialIssuers[issuer]) revert ITreasuryTypes.InvalidSignature();
        if (block.timestamp > deadline) revert ITreasuryTypes.AuthorizationExpired();

        uint256 nonce = s.authNonces[caller];
        if (
            !verifier.verifyExclusionCredential(
                issuer,
                epoch,
                caller,
                nonce,
                evidenceHash,
                deadline,
                issuerSignature
            )
        ) {
            revert ITreasuryTypes.InvalidSignature();
        }

        _validateExclusionFlag(s, epoch, caller, amount, evidenceHash);
        s.authNonces[caller] = nonce + 1;
        _commitExclusionFlag(s, epoch, caller, amount, evidenceHash, 0);
    }

    function approveExclusionClaim(
        DisputeLedgerStore storage s,
        address approver,
        uint256 epoch,
        address pharmacy
    ) external {
        uint256 amount = s.flaggedAmount[epoch][pharmacy];
        if (amount == 0) revert ITreasuryTypes.NoFlaggedClaim();
        if (!s.isExclusionDispute[epoch][pharmacy]) revert ITreasuryTypes.NotExclusionDispute();

        s.exclusionApproved[epoch][pharmacy] = true;
        emit ExclusionClaimApproved(epoch, pharmacy, amount, approver);
    }

    function retractClaimDispute(
        DisputeLedgerStore storage s,
        address patientFund,
        address pharmacy,
        uint256 epoch
    ) external returns (address refundRecipient, uint256 refundAmount) {
        uint256 amount = s.flaggedAmount[epoch][pharmacy];
        if (amount == 0) revert ITreasuryTypes.NoFlaggedClaim();

        uint256 flaggedAt = s.disputeFlaggedTimestamp[epoch][pharmacy];
        if (block.timestamp < flaggedAt || block.timestamp - flaggedAt < DISPUTE_TIMEOUT) {
            revert ITreasuryTypes.DisputeTimeoutNotElapsed();
        }

        bool isExclusion = s.isExclusionDispute[epoch][pharmacy];

        s.disputeUsedInEpoch[epoch][pharmacy] = false;
        s.hasClaimed[epoch][pharmacy] = false;
        s.flaggedAmount[epoch][pharmacy] = 0;
        s.disputeFlaggedTimestamp[epoch][pharmacy] = 0;

        if (isExclusion) {
            s.isExclusionDispute[epoch][pharmacy] = false;
            s.exclusionApproved[epoch][pharmacy] = false;
            s.totalFlaggedExclusion -= amount;

            uint256 bond = s.exclusionBonds[epoch][pharmacy];
            if (bond > 0) {
                s.exclusionBonds[epoch][pharmacy] = 0;
                s.totalExclusionBonds -= bond;
                refundRecipient = pharmacy;
                refundAmount = bond;
            }

            emit ClaimDisputeRetracted(epoch, pharmacy, amount, true, false);
            return (refundRecipient, refundAmount);
        }

        s.epochClaimedTotal[epoch] -= amount;
        s.epochRootClaimedTotal[epoch] -= amount;
        s.pharmacyClaimedThisEpoch[epoch][pharmacy] -= amount;
        if (epoch == s.currentEpoch) {
            s.epochVolume -= amount;
        }
        s.totalFlaggedNormal -= amount;

        bool wasRecalled = s.epochRecalled[epoch];
        if (wasRecalled) {
            emit ClaimDisputeRetracted(epoch, pharmacy, amount, false, true);
            return (patientFund, amount);
        }

        s.epochEscrow[epoch] += amount;
        s.totalEscrowed += amount;
        emit ClaimDisputeRetracted(epoch, pharmacy, amount, false, false);
        return (address(0), 0);
    }

    function resolveClaim(
        DisputeLedgerStore storage s,
        address patientFund,
        uint256 epoch,
        address pharmacy,
        ITreasuryTypes.DisputeResolution resolution,
        bytes32 evidenceHash
    ) external returns (address payoutRecipient, uint256 payoutAmount) {
        if (evidenceHash == bytes32(0)) revert ITreasuryTypes.ZeroEvidenceHash();

        uint256 amount = s.flaggedAmount[epoch][pharmacy];
        if (amount == 0) revert ITreasuryTypes.NoFlaggedClaim();

        bool isExclusion = s.isExclusionDispute[epoch][pharmacy];

        if (isExclusion) {
            if (
                resolution == ITreasuryTypes.DisputeResolution.SEND_TO_PATIENT_FUND ||
                resolution == ITreasuryTypes.DisputeResolution.DISMISS_RESTORE_CLAIM
            ) {
                revert ITreasuryTypes.InvalidExclusionResolution();
            }
            if (
                resolution == ITreasuryTypes.DisputeResolution.RELEASE_TO_PHARMACY ||
                resolution == ITreasuryTypes.DisputeResolution.RELEASE_PARTIAL
            ) {
                uint256 totalTransfer = _settleExclusionRelease(
                    s,
                    epoch,
                    pharmacy,
                    amount,
                    evidenceHash,
                    resolution == ITreasuryTypes.DisputeResolution.RELEASE_PARTIAL
                );
                return (pharmacy, totalTransfer);
            }
        } else {
            if (resolution == ITreasuryTypes.DisputeResolution.RELEASE_PARTIAL) {
                revert ITreasuryTypes.NotExclusionDispute();
            }
            if (resolution == ITreasuryTypes.DisputeResolution.DISMISS_RESTORE_CLAIM && s.epochRecalled[epoch]) {
                revert ITreasuryTypes.InvalidDisputeResolution();
            }
        }

        s.flaggedAmount[epoch][pharmacy] = 0;
        s.disputeFlaggedTimestamp[epoch][pharmacy] = 0;

        if (isExclusion) {
            s.isExclusionDispute[epoch][pharmacy] = false;
            s.exclusionApproved[epoch][pharmacy] = false;
            s.totalFlaggedExclusion -= amount;
            s.hasClaimed[epoch][pharmacy] = false;

            uint256 bond = s.exclusionBonds[epoch][pharmacy];
            if (bond > 0) {
                s.exclusionBonds[epoch][pharmacy] = 0;
                s.totalExclusionBonds -= bond;
                s.accruedPatientFund += bond;
                emit PatientFundAccrued(epoch, bond);
            }
        } else {
            s.totalFlaggedNormal -= amount;

            if (
                resolution == ITreasuryTypes.DisputeResolution.DISMISS ||
                resolution == ITreasuryTypes.DisputeResolution.DISMISS_RESTORE_CLAIM
            ) {
                s.epochClaimedTotal[epoch] -= amount;
                s.epochRootClaimedTotal[epoch] -= amount;
                s.pharmacyClaimedThisEpoch[epoch][pharmacy] -= amount;
                if (epoch == s.currentEpoch) {
                    s.epochVolume -= amount;
                }

                if (resolution == ITreasuryTypes.DisputeResolution.DISMISS_RESTORE_CLAIM) {
                    s.hasClaimed[epoch][pharmacy] = false;
                }

                if (!s.epochRecalled[epoch]) {
                    s.epochEscrow[epoch] += amount;
                    s.totalEscrowed += amount;
                }
            }
        }

        uint256 netToPharmacy = 0;
        if (resolution == ITreasuryTypes.DisputeResolution.RELEASE_TO_PHARMACY) {
            netToPharmacy = _accruePatientShare(s, epoch, amount);
        } else if (resolution == ITreasuryTypes.DisputeResolution.SEND_TO_PATIENT_FUND) {
            s.accruedPatientFund += amount;
            emit PatientFundAccrued(epoch, amount);
        }

        emit ClaimResolved(epoch, pharmacy, amount, resolution, isExclusion, evidenceHash);

        if (resolution == ITreasuryTypes.DisputeResolution.RELEASE_TO_PHARMACY) {
            return (pharmacy, netToPharmacy);
        }
        if (resolution == ITreasuryTypes.DisputeResolution.DISMISS && !isExclusion && s.epochRecalled[epoch]) {
            return (patientFund, amount);
        }
        return (address(0), 0);
    }

    function _validateExclusionFlag(
        DisputeLedgerStore storage s,
        uint256 epoch,
        address pharmacy,
        uint256 amount,
        bytes32 evidenceHash
    ) private view {
        if (evidenceHash == bytes32(0)) revert ITreasuryTypes.ZeroEvidenceHash();
        if (epoch != s.currentEpoch) revert ITreasuryTypes.CanOnlyFlagCurrentEpoch();
        if (s.sanctioned[pharmacy]) revert ITreasuryTypes.Sanctioned();
        if (s.hasClaimed[epoch][pharmacy]) revert ITreasuryTypes.AlreadyClaimed();
        if (s.flaggedAmount[epoch][pharmacy] != 0) revert ITreasuryTypes.AlreadyFlagged();
        if (s.disputeUsedInEpoch[epoch][pharmacy]) revert ITreasuryTypes.DisputeAlreadyUsedInEpoch();
        if (amount == 0) revert ITreasuryTypes.ZeroAmount();
        if (s.epochMerkleRoot[epoch] == bytes32(0)) revert ITreasuryTypes.NoRootForEpoch();
        if (amount > s.dailyVolumeCap) revert ITreasuryTypes.DailyCapExceeded();
        if (amount > s.hardAbsoluteVolumeCap) revert ITreasuryTypes.HardCapExceeded();
    }

    function _commitExclusionFlag(
        DisputeLedgerStore storage s,
        uint256 epoch,
        address pharmacy,
        uint256 amount,
        bytes32 evidenceHash,
        uint256 bond
    ) private {
        s.disputeUsedInEpoch[epoch][pharmacy] = true;
        s.hasClaimed[epoch][pharmacy] = true;
        s.flaggedAmount[epoch][pharmacy] = amount;
        s.disputeFlaggedTimestamp[epoch][pharmacy] = block.timestamp;
        s.isExclusionDispute[epoch][pharmacy] = true;
        s.totalFlaggedExclusion += amount;

        if (bond > 0) {
            s.exclusionBonds[epoch][pharmacy] = bond;
            s.totalExclusionBonds += bond;
        }

        emit ExclusionClaimFlagged(epoch, pharmacy, amount, evidenceHash);
    }

    function _settleExclusionRelease(
        DisputeLedgerStore storage s,
        uint256 epoch,
        address pharmacy,
        uint256 amount,
        bytes32 evidenceHash,
        bool allowPartial
    ) private returns (uint256 totalTransfer) {
        if (!s.exclusionApproved[epoch][pharmacy]) revert ITreasuryTypes.ExclusionApprovalRequired();

        uint256 paidGross = 0;
        uint256 carriedGross = 0;

        if (allowPartial) {
            if (s.exclusionRemediationReserve == 0) revert ITreasuryTypes.InsufficientExclusionReserve();
            uint256 activeCapUsed = epoch == s.currentEpoch ? s.epochVolume : s.epochClaimedTotal[epoch];
            if (activeCapUsed >= s.dailyVolumeCap) revert ITreasuryTypes.DailyCapExceeded();
            if (activeCapUsed >= s.hardAbsoluteVolumeCap) revert ITreasuryTypes.HardCapExceeded();

            uint256 dailyRoom = s.dailyVolumeCap - activeCapUsed;
            uint256 hardRoom = s.hardAbsoluteVolumeCap - activeCapUsed;
            uint256 capRoom = dailyRoom <= hardRoom ? dailyRoom : hardRoom;
            if (s.exclusionRemediationReserve < capRoom) {
                capRoom = s.exclusionRemediationReserve;
            }
            paidGross = amount <= capRoom ? amount : capRoom;
            carriedGross = amount - paidGross;
        } else {
            uint256 newEpochTotal = s.epochClaimedTotal[epoch] + amount;
            if (newEpochTotal > s.dailyVolumeCap) revert ITreasuryTypes.DailyCapExceeded();
            if (newEpochTotal > s.hardAbsoluteVolumeCap) revert ITreasuryTypes.HardCapExceeded();
            if (s.exclusionRemediationReserve < amount) revert ITreasuryTypes.InsufficientExclusionReserve();
            paidGross = amount;
        }

        s.flaggedAmount[epoch][pharmacy] = 0;
        s.disputeFlaggedTimestamp[epoch][pharmacy] = 0;
        s.isExclusionDispute[epoch][pharmacy] = false;
        s.exclusionApproved[epoch][pharmacy] = false;
        s.totalFlaggedExclusion -= amount;

        uint256 refundBond = s.exclusionBonds[epoch][pharmacy];
        if (refundBond > 0) {
            s.exclusionBonds[epoch][pharmacy] = 0;
            s.totalExclusionBonds -= refundBond;
        }

        s.exclusionRemediationReserve -= paidGross;
        s.epochClaimedTotal[epoch] += paidGross;
        s.epochExclusionPaidTotal[epoch] += paidGross;
        s.pharmacyClaimedThisEpoch[epoch][pharmacy] += paidGross;
        if (epoch == s.currentEpoch) {
            s.epochVolume += paidGross;
        }

        if (carriedGross > 0) {
            s.carriedExclusionAmount[pharmacy] += carriedGross;
            s.carriedExclusionEpoch[pharmacy] = s.currentEpoch;
        }

        uint256 netToPharmacy = _accruePatientShare(s, epoch, paidGross);

        emit ClaimResolved(
            epoch,
            pharmacy,
            paidGross,
            allowPartial ? ITreasuryTypes.DisputeResolution.RELEASE_PARTIAL : ITreasuryTypes.DisputeResolution.RELEASE_TO_PHARMACY,
            true,
            evidenceHash
        );
        if (allowPartial) {
            emit PartialSettlementRecorded(epoch, pharmacy, paidGross, carriedGross, true);
        }

        return netToPharmacy + refundBond;
    }

    function _accruePatientShare(
        DisputeLedgerStore storage s,
        uint256 epoch,
        uint256 grossAmount
    ) private returns (uint256 netToPharmacy) {
        uint256 patientShare = (grossAmount * s.patientClaimBP) / BP_DENOM;
        netToPharmacy = grossAmount - patientShare;
        if (patientShare > 0) {
            s.accruedPatientFund += patientShare;
            emit PatientFundAccrued(epoch, patientShare);
        }
    }
}
