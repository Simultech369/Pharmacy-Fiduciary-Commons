// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { ReentrancyGuard } from "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import { Pausable } from "@openzeppelin/contracts/security/Pausable.sol";
import { CompactAccessControlEnumerable } from "./libraries/CompactAccessControlEnumerable.sol";
import { TreasuryVerifier, ClaimAuth } from "./libraries/TreasuryVerifier.sol";
import { ITreasuryTypes, DisputeLedgerStore, TreasuryDisputeLib } from "./libraries/TreasuryDisputeLib.sol";

/**
 * @title  PBMRebateTreasury
 * @author Pharmacy Fiduciary Commons
 * @notice Transparent on-chain rebate capture and distribution engine.
 *         Routes PBM rebates back to independent pharmacies and patients -
 *         auditable, ungameable, and publicly verifiable.
 */
contract PBMRebateTreasury is
    ITreasuryTypes,
    CompactAccessControlEnumerable,
    ReentrancyGuard,
    Pausable
{
    // =========================================================
    // ROLES & CONSTANTS
    // =========================================================

    bytes32 private constant COUNCIL_ROLE        = keccak256("COUNCIL_ROLE");
    bytes32 private constant EXECUTOR_ROLE       = keccak256("EXECUTOR_ROLE");
    bytes32 private constant ROOT_CONFIRMER_ROLE = keccak256("ROOT_CONFIRMER_ROLE");
    bytes32 private constant GUARDIAN_ROLE       = keccak256("GUARDIAN_ROLE");

    uint256 private constant BP_DENOM = 10_000;
    uint256 private constant MIN_PATIENT_CLAIM_BP = 500;
    uint256 private constant MAX_PATIENT_CLAIM_BP = 3_000;
    uint256 private constant MAX_GOVERNANCE_BP = 500;
    uint256 private constant MAX_APPEAL_REASON_LENGTH = 256;

    uint256 public governanceBP = 100;

    uint256 private constant MIN_EPOCH_DURATION = 3 days;
    uint256 public immutable minimumEpochVolume;

    uint256 private constant RECALL_DELAY = 30 days;
    uint256 public constant DISPUTE_TIMEOUT = 30 days;
    uint256 private constant ROOT_PROPOSAL_EXPIRY = 7 days;
    uint256 private constant STALE_DISTRIBUTION_RECOVERY_DELAY = 180 days;

    // =========================================================
    // IMMUTABLE CORE
    // =========================================================

    IERC20  public immutable token;
    address public immutable patientFund;
    TreasuryVerifier public immutable verifier;

    // =========================================================
    // MUTABLE (executor-governed) & CORE BUCKETS
    // =========================================================

    address public environmentalFund;

    uint256 public distributionPool;
    uint256 public governanceReserve;
    uint256 private _totalCarriedEscrow;
    uint256 private _minimumDepositAmount;

    uint256 public epochStartTimestamp;
    uint256 public lastDepositTimestamp;
    mapping(uint256 => uint256) public epochPublishedTimestamp;
    mapping(address => bool) private _appealPending;

    // Shared custody-local dispute & epoch ledger (accessed directly and via TreasuryDisputeLib)
    DisputeLedgerStore private _ds;

    // =========================================================
    // PENDING ROOT (co-sign gate) & CARRY-FORWARD ROOT STATE
    // =========================================================

    struct PendingRoot {
        bytes32 root;
        uint256 totalAmount;
        address proposer;
        uint256 proposedAt;
    }

    mapping(uint256 => PendingRoot) public pendingRoot;

    mapping(address => uint256) private _carriedRootAmount;
    mapping(address => uint256) private _carriedRootEpoch;
    mapping(address => uint256) private _carriedRootSince;

    // =========================================================
    // REBATE DEPOSIT TRACKING
    // =========================================================

    struct RebateDeposit {
        address depositor;
        uint256 amount;
        uint256 timestamp;
        string  source;
    }

    RebateDeposit[] private _rebateDeposits;
    uint256 public totalRebateDeposited;

    // =========================================================
    // CONSTRUCTOR & SHARED HELPERS
    // =========================================================

    constructor(
        address _token,
        address _patientFund,
        address _environmentalFund,
        uint256 _initialDailyCap,
        uint256 _minimumEpochVolume,
        address _council,
        address _rootConfirmer,
        address _executor,
        address _guardian
    ) {
        if (_token             == address(0)) revert InvalidAddress();
        if (_patientFund       == address(0)) revert InvalidAddress();
        if (_environmentalFund == address(0)) revert InvalidAddress();
        if (_council           == address(0)) revert InvalidAddress();
        if (_rootConfirmer     == address(0)) revert InvalidAddress();
        if (_executor          == address(0)) revert InvalidAddress();
        if (_guardian          == address(0)) revert InvalidAddress();
        if (_guardian          == _council)   revert GuardianMustDifferFromCouncil();
        if (_initialDailyCap   == 0)          revert ZeroCap();
        if (_minimumEpochVolume == 0)         revert ZeroAmount();
        if (_minimumEpochVolume > _initialDailyCap) revert MinimumEpochVolumeExceedsDailyCap();
        if (_rootConfirmer     == _council)   revert RootConfirmerMustDifferFromCouncil();
        if (_rootConfirmer     == _guardian)  revert GovernanceRoleSeparationViolation();

        token             = IERC20(_token);
        patientFund       = _patientFund;
        environmentalFund = _environmentalFund;
        verifier          = new TreasuryVerifier(address(this));

        _ds.patientClaimBP        = 1_000;
        _ds.dailyVolumeCap        = _initialDailyCap;
        _ds.hardAbsoluteVolumeCap = _initialDailyCap * 10;
        minimumEpochVolume        = _minimumEpochVolume;

        epochStartTimestamp  = block.timestamp;
        lastDepositTimestamp = block.timestamp;

        _setRoleAdmin(EXECUTOR_ROLE, EXECUTOR_ROLE);
        _setRoleAdmin(ROOT_CONFIRMER_ROLE, EXECUTOR_ROLE);
        _grantRole(DEFAULT_ADMIN_ROLE,  _council);
        _grantRole(COUNCIL_ROLE,        _council);
        _grantRole(ROOT_CONFIRMER_ROLE, _rootConfirmer);
        _grantRole(EXECUTOR_ROLE,       _executor);
        _grantRole(GUARDIAN_ROLE,       _guardian);

        emit EpochStarted(_ds.currentEpoch, block.timestamp);
    }

    function _onlyRole(bytes32 role) private view {
        _checkRole(role);
    }

    function _safeTransferCall(IERC20 tok, bytes memory callData) private {
        address target = address(tok);
        if (target.code.length == 0) revert InvalidAddress();
        (bool ok, bytes memory ret) = target.call(callData);
        if (!ok) {
            if (ret.length > 0) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
            revert TokenTransferFailed();
        }
        if (ret.length > 0 && !abi.decode(ret, (bool))) {
            revert TokenTransferFailed();
        }
    }

    function _safeTransfer(IERC20 tok, address to, uint256 amt) private {
        _safeTransferCall(tok, abi.encodeWithSelector(IERC20.transfer.selector, to, amt));
    }

    function _grantRole(bytes32 role, address account) internal override {
        if (
            (role == ROOT_CONFIRMER_ROLE && hasRole(COUNCIL_ROLE, account)) ||
            (role == ROOT_CONFIRMER_ROLE && hasRole(GUARDIAN_ROLE, account)) ||
            (role == COUNCIL_ROLE && hasRole(ROOT_CONFIRMER_ROLE, account)) ||
            (role == GUARDIAN_ROLE && (hasRole(COUNCIL_ROLE, account) || hasRole(DEFAULT_ADMIN_ROLE, account))) ||
            (role == GUARDIAN_ROLE && hasRole(ROOT_CONFIRMER_ROLE, account)) ||
            ((role == COUNCIL_ROLE || role == DEFAULT_ADMIN_ROLE) && hasRole(GUARDIAN_ROLE, account))
        ) {
            revert GovernanceRoleSeparationViolation();
        }
        super._grantRole(role, account);
    }

    function _hasReachedDelay(uint256 startedAt, uint256 delaySeconds) private view returns (bool) {
        if (block.timestamp < startedAt) return false;
        return block.timestamp - startedAt >= delaySeconds;
    }

    function _hasPassedDelay(uint256 startedAt, uint256 delaySeconds) private view returns (bool) {
        if (block.timestamp <= startedAt) return false;
        return block.timestamp - startedAt > delaySeconds;
    }

    function _deadlineAt(uint256 startedAt, uint256 delaySeconds) private pure returns (uint256) {
        if (startedAt > type(uint256).max - delaySeconds) return type(uint256).max;
        return startedAt + delaySeconds;
    }

    function _pullExactTokens(address from, uint256 amount) private {
        uint256 balanceBefore = token.balanceOf(address(this));
        _safeTransferCall(
            token,
            abi.encodeWithSelector(IERC20.transferFrom.selector, from, address(this), amount)
        );
        uint256 balanceAfter = token.balanceOf(address(this));
        uint256 received = balanceAfter >= balanceBefore ? balanceAfter - balanceBefore : 0;
        if (received != amount) {
            revert TokenTransferAmountMismatch(amount, received);
        }
    }

    function _accruePatientShare(uint256 epoch, uint256 grossAmount) private returns (uint256 patientShare, uint256 netToPharmacy) {
        patientShare = (grossAmount * _ds.patientClaimBP) / BP_DENOM;
        netToPharmacy = grossAmount - patientShare;
        if (patientShare > 0) {
            _ds.accruedPatientFund += patientShare;
            emit PatientFundAccrued(epoch, patientShare);
        }
    }

    receive()  external payable { revert ETHNotAccepted(); }
    fallback() external payable { revert NoFallback(); }

    // =========================================================
    // REBATE DEPOSIT
    // =========================================================

    function depositRebate(uint256 amount, string calldata source)
        external
        nonReentrant
    {
        _requireNotPaused();
        if (_ds.sanctioned[msg.sender]) revert Sanctioned();
        if (amount == 0) revert ZeroAmount();
        if (amount < _minimumDepositAmount) revert DepositBelowMinimum();
        uint256 srcLen = bytes(source).length;
        if (srcLen == 0 || srcLen > 256) revert InvalidSource();

        _pullExactTokens(msg.sender, amount);

        uint256 forGovernance   = (amount * governanceBP) / BP_DENOM;
        uint256 forDistribution = amount - forGovernance;

        governanceReserve    += forGovernance;
        distributionPool     += forDistribution;
        totalRebateDeposited += amount;
        lastDepositTimestamp  = block.timestamp;

        uint256 minIndexed = minimumEpochVolume / 1_000;
        if (minIndexed == 0) minIndexed = 1;

        uint256 depositId = type(uint256).max;
        if (amount >= minIndexed) {
            depositId = _rebateDeposits.length;
            _rebateDeposits.push(RebateDeposit({
                depositor: msg.sender,
                amount:    amount,
                timestamp: block.timestamp,
                source:    source
            }));
        }

        emit RebateDeposited(depositId, msg.sender, amount, forDistribution, forGovernance, source);
    }

    function fundExclusionRemediation(uint256 amount)
        external
        nonReentrant
    {
        _requireNotPaused();
        if (_ds.sanctioned[msg.sender]) revert Sanctioned();
        if (amount == 0) revert ZeroAmount();
        _pullExactTokens(msg.sender, amount);
        _ds.exclusionRemediationReserve += amount;
        emit ExclusionRemediationFunded(msg.sender, amount);
    }

    // =========================================================
    // ROOT PUBLICATION - CO-SIGN GATE
    // =========================================================

    function proposeRoot(bytes32 root, uint256 totalAmount) external {
        _onlyRole(COUNCIL_ROLE);
        _requireNotPaused();
        uint256 epoch = _ds.currentEpoch;
        if (_ds.epochMerkleRoot[epoch] != bytes32(0)) revert RootAlreadyLive();

        PendingRoot storage pr = pendingRoot[epoch];
        if (pr.proposedAt != 0 && !_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) {
            revert ProposalPendingOrNotExpired();
        }
        if (root == bytes32(0))  revert InvalidRoot();
        if (totalAmount == 0)    revert ZeroTotal();
        if (totalAmount > _ds.dailyVolumeCap)        revert DailyCapExceeded();
        if (totalAmount > _ds.hardAbsoluteVolumeCap) revert HardCapExceeded();
        if (distributionPool < totalAmount)          revert InsufficientDistributionPool();

        pendingRoot[epoch] = PendingRoot({
            root:        root,
            totalAmount: totalAmount,
            proposer:    msg.sender,
            proposedAt:  block.timestamp
        });

        emit RootProposed(epoch, root, totalAmount, msg.sender, _deadlineAt(block.timestamp, ROOT_PROPOSAL_EXPIRY));
    }

    function confirmRoot(uint256 epoch) external {
        _onlyRole(ROOT_CONFIRMER_ROLE);
        _requireNotPaused();
        if (epoch != _ds.currentEpoch) revert WrongEpoch();

        PendingRoot storage pr = pendingRoot[epoch];
        if (pr.proposedAt == 0)            revert NoPendingRoot();
        if (_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) revert ProposalExpired();
        if (_ds.epochMerkleRoot[epoch] != bytes32(0)) revert RootAlreadyLive();

        if (pr.totalAmount > _ds.dailyVolumeCap)        revert DailyCapExceeded();
        if (pr.totalAmount > _ds.hardAbsoluteVolumeCap) revert HardCapExceeded();
        if (distributionPool < pr.totalAmount)          revert InsufficientDistributionPool();

        bytes32 confirmedRoot   = pr.root;
        uint256 confirmedTotal  = pr.totalAmount;

        _ds.epochMerkleRoot[epoch]     = confirmedRoot;
        _ds.epochRootTotal[epoch]      = confirmedTotal;
        epochPublishedTimestamp[epoch] = block.timestamp;

        distributionPool      -= confirmedTotal;
        _ds.epochEscrow[epoch] = confirmedTotal;
        _ds.totalEscrowed     += confirmedTotal;

        delete pendingRoot[epoch];

        emit RootConfirmed(epoch, confirmedRoot, confirmedTotal, msg.sender);
    }

    function clearExpiredProposal(uint256 epoch) external {
        PendingRoot storage pr = pendingRoot[epoch];
        if (pr.proposedAt == 0) revert NoPendingRoot();
        if (!_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) revert NotExpired();
        delete pendingRoot[epoch];
        emit RootProposalExpired(epoch);
    }

    // =========================================================
    // CLAIM & PATIENT FUND PULL ISOLATION
    // =========================================================

    function withdrawPatientFund() external nonReentrant returns (uint256 amount) {
        amount = _ds.accruedPatientFund;
        if (amount == 0) revert ZeroAmount();

        _ds.accruedPatientFund = 0;
        emit PatientFundWithdrawn(patientFund, amount, msg.sender);

        _safeTransfer(token, patientFund, amount);
    }

    function claim(
        uint256 amount,
        uint256 eligibleCap,
        bytes32[] calldata proof
    )
        external
        nonReentrant
    {
        _requireNotPaused();
        _executeMerkleClaim(msg.sender, msg.sender, amount, eligibleCap, proof, false);
    }

    /**
     * @notice Unified routed, gas-relayer EIP-712 (D-03), and cap-bounded partial/carry-forward (D-06) claim.
     * @dev    When msg.sender == auth.claimant and signature.length == 0, executes directly without signature overhead.
     */
    function claimWithAuthorization(
        ClaimAuth calldata auth,
        bytes32[] calldata proof,
        bytes calldata signature
    )
        external
        nonReentrant
        returns (uint256 paidGross, uint256 carriedGross)
    {
        _requireNotPaused();
        if (auth.claimant == address(0) || auth.recipient == address(0)) revert InvalidAddress();
        if (block.timestamp > auth.deadline) revert AuthorizationExpired();

        if (msg.sender != auth.claimant || signature.length > 0) {
            uint256 nonce = _ds.authNonces[auth.claimant];
            if (!verifier.verifyClaimAuthorization(_ds.currentEpoch, nonce, auth, signature)) {
                revert InvalidSignature();
            }
            _ds.authNonces[auth.claimant] = nonce + 1;
        }

        return _executeMerkleClaim(
            auth.claimant,
            auth.recipient,
            auth.amount,
            auth.eligibleCap,
            proof,
            auth.allowPartial
        );
    }

    function _verifyRootLeaf(
        uint256 epoch,
        address claimant,
        uint256 amount,
        uint256 eligibleCap,
        bytes32[] calldata proof
    ) private view returns (uint256 newRootClaimed) {
        if (_ds.hasClaimed[epoch][claimant])         revert AlreadyClaimed();
        if (_ds.flaggedAmount[epoch][claimant] != 0) revert AlreadyFlagged();

        bytes32 root = _ds.epochMerkleRoot[epoch];
        if (root == bytes32(0)) revert NoRootForEpoch();

        if (!verifier.verifyMerkleLeaf(root, claimant, amount, eligibleCap, proof)) {
            revert InvalidProof();
        }

        if (_ds.pharmacyClaimedThisEpoch[epoch][claimant] + amount > eligibleCap) {
            revert PharmacyCapExceeded();
        }

        newRootClaimed = _ds.epochRootClaimedTotal[epoch] + amount;
        if (newRootClaimed > _ds.epochRootTotal[epoch]) revert RootTotalExceeded();
        if (_ds.epochEscrow[epoch] < amount) revert DistributionPoolDepleted();
    }

    function _executeMerkleClaim(
        address claimant,
        address recipient,
        uint256 amount,
        uint256 eligibleCap,
        bytes32[] calldata proof,
        bool allowPartial
    )
        private
        returns (uint256 paidGross, uint256 carriedGross)
    {
        if (recipient == address(0)) revert InvalidAddress();
        if (_ds.sanctioned[claimant] || _ds.sanctioned[recipient]) revert Sanctioned();

        uint256 epoch = _ds.currentEpoch;
        uint256 newRootClaimed = _verifyRootLeaf(epoch, claimant, amount, eligibleCap, proof);

        if (allowPartial) {
            uint256 capRoom = _remainingEpochCapRoom();
            paidGross = amount <= capRoom ? amount : capRoom;
            carriedGross = amount - paidGross;
        } else {
            if (_ds.epochVolume + amount > _ds.dailyVolumeCap)        revert DailyCapExceeded();
            if (_ds.epochVolume + amount > _ds.hardAbsoluteVolumeCap) revert HardCapExceeded();
            paidGross = amount;
        }

        _ds.hasClaimed[epoch][claimant]                = true;
        _ds.pharmacyClaimedThisEpoch[epoch][claimant] += amount;
        _ds.epochVolume                               += paidGross;
        _ds.epochClaimedTotal[epoch]                  += paidGross;
        _ds.epochRootClaimedTotal[epoch]               = newRootClaimed;
        _ds.epochEscrow[epoch]                        -= amount;
        _ds.totalEscrowed                             -= amount;

        if (carriedGross > 0) {
            _carriedRootAmount[claimant] += carriedGross;
            _totalCarriedEscrow          += carriedGross;
            _carriedRootEpoch[claimant]   = epoch;
            if (_carriedRootSince[claimant] == 0) {
                _carriedRootSince[claimant] = block.timestamp;
            }
        }

        (uint256 patientShare, uint256 netToPharmacy) = _accruePatientShare(epoch, paidGross);

        emit Claimed(epoch, claimant, paidGross, netToPharmacy, patientShare);
        if (allowPartial) {
            emit PartialSettlementRecorded(epoch, claimant, paidGross, carriedGross, false);
        } else if (recipient != claimant) {
            emit ClaimRouted(epoch, claimant, recipient, netToPharmacy);
        }

        _safeTransfer(token, recipient, netToPharmacy);
    }

    function claimCarried(address recipient, bool isExclusion)
        external
        nonReentrant
        returns (uint256 paidGross, uint256 remainingCarry)
    {
        _requireNotPaused();
        if (recipient == address(0)) revert InvalidAddress();
        if (_ds.sanctioned[msg.sender] || _ds.sanctioned[recipient]) revert Sanctioned();

        uint256 owed = isExclusion ? _ds.carriedExclusionAmount[msg.sender] : _carriedRootAmount[msg.sender];
        if (owed == 0) revert NothingToCarrySettle();

        uint256 epoch = _ds.currentEpoch;
        uint256 lastEpoch = isExclusion ? _ds.carriedExclusionEpoch[msg.sender] : _carriedRootEpoch[msg.sender];
        if (epoch <= lastEpoch) revert CarryEpochNotAdvanced();

        uint256 capRoom = _remainingEpochCapRoom();
        if (isExclusion) {
            if (_ds.exclusionRemediationReserve == 0) revert InsufficientExclusionReserve();
            if (_ds.exclusionRemediationReserve < capRoom) {
                capRoom = _ds.exclusionRemediationReserve;
            }
        }

        paidGross = owed <= capRoom ? owed : capRoom;
        remainingCarry = owed - paidGross;

        if (isExclusion) {
            _ds.carriedExclusionAmount[msg.sender] = remainingCarry;
            _ds.carriedExclusionEpoch[msg.sender]  = epoch;
            _ds.exclusionRemediationReserve       -= paidGross;
            _ds.epochExclusionPaidTotal[epoch]    += paidGross;
            _ds.pharmacyClaimedThisEpoch[epoch][msg.sender] += paidGross;
        } else {
            _carriedRootAmount[msg.sender] = remainingCarry;
            _carriedRootEpoch[msg.sender]  = epoch;
            if (remainingCarry == 0) {
                _carriedRootSince[msg.sender] = 0;
            }
            _totalCarriedEscrow -= paidGross;
        }

        _ds.epochVolume              += paidGross;
        _ds.epochClaimedTotal[epoch] += paidGross;

        (, uint256 netToPharmacy) = _accruePatientShare(epoch, paidGross);

        emit CarriedSettlementPaid(epoch, msg.sender, recipient, paidGross, remainingCarry, isExclusion);
        _safeTransfer(token, recipient, netToPharmacy);
    }

    function recallStaleCarryForward(address pharmacy)
        external
        nonReentrant
    {
        _onlyRole(COUNCIL_ROLE);
        uint256 owed = _carriedRootAmount[pharmacy];
        if (owed == 0) revert NothingToRecall();
        if (!_hasReachedDelay(_carriedRootSince[pharmacy], STALE_DISTRIBUTION_RECOVERY_DELAY)) {
            revert RecoveryDelayNotElapsed();
        }

        _carriedRootAmount[pharmacy] = 0;
        _carriedRootSince[pharmacy]  = 0;
        _totalCarriedEscrow         -= owed;
        _ds.accruedPatientFund      += owed;

        emit StaleCarryForwardRecalled(pharmacy, owed);
    }

    function _remainingEpochCapRoom() private view returns (uint256) {
        if (_ds.epochVolume >= _ds.dailyVolumeCap) revert DailyCapExceeded();
        if (_ds.epochVolume >= _ds.hardAbsoluteVolumeCap) revert HardCapExceeded();
        uint256 dailyRoom = _ds.dailyVolumeCap - _ds.epochVolume;
        uint256 hardRoom = _ds.hardAbsoluteVolumeCap - _ds.epochVolume;
        return dailyRoom <= hardRoom ? dailyRoom : hardRoom;
    }

    // =========================================================
    // DISPUTE RESOLUTION (delegated to TreasuryDisputeLib)
    // =========================================================

    function flagClaim(
        uint256 epoch,
        uint256 amount,
        uint256 eligibleCap,
        bytes32[] calldata proof,
        bytes32 evidenceHash
    )
        external
    {
        _requireNotPaused();
        TreasuryDisputeLib.flagClaim(_ds, verifier, msg.sender, epoch, amount, eligibleCap, proof, evidenceHash);
    }

    function flagExclusion(uint256 epoch, uint256 amount, bytes32 evidenceHash)
        external
        nonReentrant
    {
        _requireNotPaused();
        uint256 bond = TreasuryDisputeLib.validateExclusionFlag(_ds, msg.sender, epoch, amount, evidenceHash);
        if (bond > 0) {
            _pullExactTokens(msg.sender, bond);
        }
        TreasuryDisputeLib.commitExclusionFlag(_ds, msg.sender, epoch, amount, evidenceHash, bond);
    }

    function flagExclusionWithCredential(
        uint256 epoch,
        uint256 amount,
        bytes32 evidenceHash,
        address issuer,
        uint256 deadline,
        bytes calldata issuerSignature
    )
        external
        nonReentrant
    {
        _requireNotPaused();
        TreasuryDisputeLib.flagExclusionWithCredential(
            _ds,
            verifier,
            msg.sender,
            epoch,
            amount,
            evidenceHash,
            issuer,
            deadline,
            issuerSignature
        );
    }

    function approveExclusionClaim(uint256 epoch, address pharmacy) external {
        _onlyRole(ROOT_CONFIRMER_ROLE);
        TreasuryDisputeLib.approveExclusionClaim(_ds, msg.sender, epoch, pharmacy);
    }

    function retractClaimDispute(uint256 epoch)
        external
        nonReentrant
    {
        _requireNotPaused();
        (address refundRecipient, uint256 refundAmount) = TreasuryDisputeLib.retractClaimDispute(
            _ds,
            patientFund,
            msg.sender,
            epoch
        );
        if (refundRecipient != address(0) && refundAmount > 0) {
            _safeTransfer(token, refundRecipient, refundAmount);
        }
    }

    function resolveClaim(
        uint256            epoch,
        address            pharmacy,
        DisputeResolution  resolution,
        bytes32            evidenceHash
    )
        external
        nonReentrant
    {
        _onlyRole(COUNCIL_ROLE);
        _requireNotPaused();
        (address payoutRecipient, uint256 payoutAmount) = TreasuryDisputeLib.resolveClaim(
            _ds,
            patientFund,
            epoch,
            pharmacy,
            resolution,
            evidenceHash
        );
        if (payoutRecipient != address(0)) {
            _safeTransfer(token, payoutRecipient, payoutAmount);
        }
    }

    // =========================================================
    // EPOCH MANAGEMENT
    // =========================================================

    function _advanceEpoch(uint256 epoch, uint256 remEscrow) private {
        emit EpochFinalized(epoch, _ds.epochVolume, remEscrow, block.timestamp);
        unchecked { _ds.currentEpoch = epoch + 1; }
        _ds.epochVolume     = 0;
        epochStartTimestamp = block.timestamp;
        emit EpochStarted(_ds.currentEpoch, block.timestamp);
    }

    function finalizeEpoch() external {
        _onlyRole(COUNCIL_ROLE);
        _requireNotPaused();
        uint256 epoch = _ds.currentEpoch;
        if (_ds.epochMerkleRoot[epoch] == bytes32(0)) revert NoRootPublished();
        if (!_hasReachedDelay(epochStartTimestamp, MIN_EPOCH_DURATION)) revert EpochTooShort();
        if (_ds.epochVolume < minimumEpochVolume) revert EpochVolumeTooLow();

        _advanceEpoch(epoch, _ds.epochEscrow[epoch]);
    }

    function finalizeStaleEpochForRecall() external {
        _onlyRole(COUNCIL_ROLE);
        _requireNotPaused();
        uint256 epoch = _ds.currentEpoch;
        uint256 publishedAt = epochPublishedTimestamp[epoch];
        if (publishedAt == 0) revert NoRootPublished();
        if (!_hasReachedDelay(epochStartTimestamp, MIN_EPOCH_DURATION)) revert EpochTooShort();
        if (_ds.epochVolume >= minimumEpochVolume) revert EpochVolumeMeetsMinimum();
        if (!_hasReachedDelay(publishedAt, RECALL_DELAY)) revert RecallDelayNotElapsed();

        uint256 remEscrow = _ds.epochEscrow[epoch];
        emit StaleEpochFinalizedForRecall(epoch, _ds.epochVolume, remEscrow, block.timestamp);
        _advanceEpoch(epoch, remEscrow);
    }

    // =========================================================
    // RECALL UNCLAIMED
    // =========================================================

    function recallUnclaimed(uint256 epoch) external nonReentrant {
        _onlyRole(COUNCIL_ROLE);
        if (epoch >= _ds.currentEpoch) revert EpochNotFinalized();
        if (_ds.epochRecalled[epoch])  revert AlreadyRecalled();

        uint256 publishedAt = epochPublishedTimestamp[epoch];
        if (publishedAt == 0) revert NoRootPublished();
        if (!_hasReachedDelay(publishedAt, RECALL_DELAY)) revert RecallDelayNotElapsed();

        uint256 unclaimed = _ds.epochEscrow[epoch];
        if (unclaimed == 0) revert NothingToRecall();

        _ds.epochRecalled[epoch] = true;
        _ds.epochEscrow[epoch]   = 0;
        _ds.totalEscrowed       -= unclaimed;

        _safeTransfer(token, patientFund, unclaimed);

        emit EpochRecalled(epoch, unclaimed);
    }

    // =========================================================
    // GOVERNANCE RESERVE
    // =========================================================

    function withdrawGovernanceReserve(address recipient, uint256 amount) external nonReentrant {
        _onlyRole(EXECUTOR_ROLE);
        if (recipient == address(0)) revert InvalidAddress();
        if (amount == 0)             revert ZeroAmount();
        if (governanceReserve < amount) revert ExceedsReserve();

        governanceReserve -= amount;
        _safeTransfer(token, recipient, amount);

        emit GovernanceReserveWithdrawn(recipient, amount);
    }

    function recoverStaleDistributionPool(address recipient, uint256 amount) external nonReentrant {
        _onlyRole(EXECUTOR_ROLE);
        if (recipient != patientFund) revert InvalidAddress();
        if (amount == 0)              revert ZeroAmount();
        if (_ds.epochMerkleRoot[_ds.currentEpoch] != bytes32(0)) revert RootAlreadyLive();
        if (!_hasReachedDelay(epochStartTimestamp, STALE_DISTRIBUTION_RECOVERY_DELAY)) {
            revert RecoveryDelayNotElapsed();
        }

        PendingRoot storage pr = pendingRoot[_ds.currentEpoch];
        if (pr.proposedAt != 0 && !_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) {
            revert ProposalPendingOrNotExpired();
        }

        if (distributionPool < amount) revert InsufficientDistributionPool();

        distributionPool -= amount;
        _safeTransfer(token, recipient, amount);

        emit StaleDistributionPoolRecovered(recipient, amount);
    }

    function skipStaleUnrootedEpoch() external nonReentrant {
        _onlyRole(EXECUTOR_ROLE);
        uint256 epoch = _ds.currentEpoch;
        if (_ds.epochMerkleRoot[epoch] != bytes32(0)) revert RootAlreadyLive();
        if (_ds.epochEscrow[epoch] != 0) revert InvalidAddress();
        if (!_hasReachedDelay(epochStartTimestamp, STALE_DISTRIBUTION_RECOVERY_DELAY)) {
            revert RecoveryDelayNotElapsed();
        }

        PendingRoot storage pr = pendingRoot[epoch];
        if (pr.proposedAt != 0 && !_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) {
            revert ProposalPendingOrNotExpired();
        }

        delete pendingRoot[epoch];

        emit StaleUnrootedEpochSkipped(epoch, msg.sender, block.timestamp);
        _advanceEpoch(epoch, 0);
    }

    // =========================================================
    // GOVERNANCE - PARAMETER MANAGEMENT
    // =========================================================

    function reduceHardCap(uint256 newCap) external {
        _onlyRole(EXECUTOR_ROLE);
        if (newCap >= _ds.hardAbsoluteVolumeCap) revert CanOnlyReduce();
        if (newCap < _ds.dailyVolumeCap)         revert BelowDailyCap();

        uint256 oldCap            = _ds.hardAbsoluteVolumeCap;
        _ds.hardAbsoluteVolumeCap = newCap;

        emit HardCapReduced(oldCap, newCap);
    }

    function updateDailyCap(uint256 newCap) external {
        _onlyRole(EXECUTOR_ROLE);
        if (newCap == 0)                        revert ZeroCap();
        if (newCap < minimumEpochVolume)        revert MinimumEpochVolumeExceedsDailyCap();
        if (newCap > _ds.hardAbsoluteVolumeCap) revert ExceedsHardCap();

        uint256 oldCap     = _ds.dailyVolumeCap;
        _ds.dailyVolumeCap = newCap;

        emit DailyCapUpdated(oldCap, newCap);
    }

    function updatePatientClaimBP(uint256 newBP) external {
        _onlyRole(EXECUTOR_ROLE);
        if (newBP < MIN_PATIENT_CLAIM_BP || newBP > MAX_PATIENT_CLAIM_BP) revert OutOfRange();
        uint256 oldBP      = _ds.patientClaimBP;
        _ds.patientClaimBP = newBP;
        emit PatientClaimBPUpdated(oldBP, newBP);
    }

    function updateGovernanceBP(uint256 newBP) external {
        _onlyRole(EXECUTOR_ROLE);
        if (newBP > MAX_GOVERNANCE_BP) revert OutOfRange();
        uint256 oldBP = governanceBP;
        governanceBP  = newBP;
        emit GovernanceBPUpdated(oldBP, newBP);
    }

    /**
     * @notice Configures deposit floor, exclusion anti-spam bond/credential gate, and optional trusted issuer.
     */
    function configureAntiSpam(
        uint256 minDeposit,
        uint256 bondAmount,
        bool requireCredWhenUnbonded,
        address credentialIssuer,
        bool issuerStatus
    ) external {
        if (!hasRole(COUNCIL_ROLE, msg.sender) && !hasRole(EXECUTOR_ROLE, msg.sender)) {
            revert InvalidAddress();
        }
        if (minDeposit > minimumEpochVolume) revert OutOfRange();
        if (bondAmount > _ds.dailyVolumeCap / 20) revert ExclusionBondTooHigh();

        _minimumDepositAmount           = minDeposit;
        _ds.exclusionDisputeBond        = bondAmount;
        _ds.requireExclusionCredential  = requireCredWhenUnbonded;
        emit AntiSpamConfigured(minDeposit, bondAmount, requireCredWhenUnbonded);

        if (credentialIssuer != address(0)) {
            _ds.trustedCredentialIssuers[credentialIssuer] = issuerStatus;
            emit TrustedCredentialIssuerUpdated(credentialIssuer, issuerStatus);
        }
    }

    function updateSanction(address account, bool status, string calldata reason) external {
        _onlyRole(COUNCIL_ROLE);
        _requireNotPaused();
        _ds.sanctioned[account] = status;
        _appealPending[account] = false;
        emit SanctionUpdated(account, status, reason);
    }

    function appealSanction(string calldata reason, bytes32 evidenceHash) external {
        if (evidenceHash == bytes32(0)) revert ZeroEvidenceHash();
        if (!_ds.sanctioned[msg.sender]) revert NotSanctioned();
        uint256 rLen = bytes(reason).length;
        if (rLen == 0 || rLen > MAX_APPEAL_REASON_LENGTH) revert InvalidAppealReason();
        if (_appealPending[msg.sender]) revert AppealAlreadyPending();
        _appealPending[msg.sender] = true;
        emit SanctionAppealed(msg.sender, reason, evidenceHash);
    }

    function setEnvironmentalFund(address _newFund) external {
        _onlyRole(EXECUTOR_ROLE);
        if (_newFund == address(0)) revert InvalidAddress();
        address oldFund   = environmentalFund;
        environmentalFund = _newFund;
        emit EnvironmentalFundUpdated(oldFund, _newFund);
    }

    // =========================================================
    // SWEEP & EMERGENCY
    // =========================================================

    function sweepETH() external nonReentrant {
        _onlyRole(EXECUTOR_ROLE);
        uint256 balance = address(this).balance;
        if (balance == 0) revert NoETH();
        (bool ok, ) = environmentalFund.call{value: balance}("");
        if (!ok) revert ETHTransferFailed();
        emit Sweep(address(0), environmentalFund, balance);
    }

    function sweep(address _token, uint256 _amount) external nonReentrant {
        _onlyRole(COUNCIL_ROLE);
        if (_token == address(0))     revert InvalidAddress();
        if (_amount == 0)             revert ZeroAmount();
        if (_token == address(token)) revert CannotSweepPayoutToken();
        _safeTransfer(IERC20(_token), patientFund, _amount);
        emit Sweep(_token, patientFund, _amount);
    }

    function pause()   external { _onlyRole(GUARDIAN_ROLE); _pause(); }
    function unpause() external { _onlyRole(COUNCIL_ROLE);  _unpause(); }

    // =========================================================
    // PUBLIC STATE GETTERS (100% ABI continuity for _ds fields)
    // =========================================================

    function patientClaimBP() external view returns (uint256) { return _ds.patientClaimBP; }
    function exclusionRemediationReserve() external view returns (uint256) { return _ds.exclusionRemediationReserve; }
    function accruedPatientFund() external view returns (uint256) { return _ds.accruedPatientFund; }
    function totalEscrowed() external view returns (uint256) { return _ds.totalEscrowed; }
    function totalFlaggedNormal() external view returns (uint256) { return _ds.totalFlaggedNormal; }
    function totalFlaggedExclusion() external view returns (uint256) { return _ds.totalFlaggedExclusion; }
    function dailyVolumeCap() external view returns (uint256) { return _ds.dailyVolumeCap; }
    function hardAbsoluteVolumeCap() external view returns (uint256) { return _ds.hardAbsoluteVolumeCap; }
    function currentEpoch() external view returns (uint256) { return _ds.currentEpoch; }
    function epochVolume() external view returns (uint256) { return _ds.epochVolume; }

    function epochMerkleRoot(uint256 epoch) external view returns (bytes32) { return _ds.epochMerkleRoot[epoch]; }
    function epochRootTotal(uint256 epoch) external view returns (uint256) { return _ds.epochRootTotal[epoch]; }
    function epochClaimedTotal(uint256 epoch) external view returns (uint256) { return _ds.epochClaimedTotal[epoch]; }
    function epochRootClaimedTotal(uint256 epoch) external view returns (uint256) { return _ds.epochRootClaimedTotal[epoch]; }
    function epochExclusionPaidTotal(uint256 epoch) external view returns (uint256) { return _ds.epochExclusionPaidTotal[epoch]; }
    function epochRecalled(uint256 epoch) external view returns (bool) { return _ds.epochRecalled[epoch]; }
    function hasClaimed(uint256 epoch, address pharmacy) external view returns (bool) { return _ds.hasClaimed[epoch][pharmacy]; }
    function pharmacyClaimedThisEpoch(uint256 epoch, address pharmacy) external view returns (uint256) { return _ds.pharmacyClaimedThisEpoch[epoch][pharmacy]; }
    function epochEscrow(uint256 epoch) external view returns (uint256) { return _ds.epochEscrow[epoch]; }
    function isExclusionDispute(uint256 epoch, address pharmacy) external view returns (bool) { return _ds.isExclusionDispute[epoch][pharmacy]; }
    function sanctioned(address account) external view returns (bool) { return _ds.sanctioned[account]; }
    function authNonces(address account) external view returns (uint256) { return _ds.authNonces[account]; }
    function flaggedAmount(uint256 epoch, address pharmacy) external view returns (uint256) { return _ds.flaggedAmount[epoch][pharmacy]; }
    function disputeFlaggedTimestamp(uint256 epoch, address pharmacy) external view returns (uint256) { return _ds.disputeFlaggedTimestamp[epoch][pharmacy]; }
    function exclusionApproved(uint256 epoch, address pharmacy) external view returns (bool) { return _ds.exclusionApproved[epoch][pharmacy]; }
    function disputeUsedInEpoch(uint256 epoch, address pharmacy) external view returns (bool) { return _ds.disputeUsedInEpoch[epoch][pharmacy]; }

    // =========================================================
    // VIEW HELPERS - dashboard and watchdog primitives
    // =========================================================

    function ring1State(address account)
        external
        view
        returns (
            uint256 minDeposit,
            uint256 exclusionBond,
            bool requireCredential,
            uint256 totalBonds,
            uint256 totalCarried,
            uint256 carriedRoot,
            uint256 carriedExclusion,
            bool appealOpen,
            bool trustedIssuer
        )
    {
        minDeposit        = _minimumDepositAmount;
        exclusionBond     = _ds.exclusionDisputeBond;
        requireCredential = _ds.requireExclusionCredential;
        totalBonds        = _ds.totalExclusionBonds;
        totalCarried      = _totalCarriedEscrow;
        carriedRoot       = _carriedRootAmount[account];
        carriedExclusion  = _ds.carriedExclusionAmount[account];
        appealOpen        = _appealPending[account];
        trustedIssuer     = _ds.trustedCredentialIssuers[account];
    }

    function unclaimedForEpoch(uint256 epoch)
        external
        view
        returns (uint256)
    {
        return _ds.epochEscrow[epoch];
    }

    function recallEligible(uint256 epoch)
        external
        view
        returns (bool)
    {
        if (epoch >= _ds.currentEpoch) return false;
        if (_ds.epochRecalled[epoch])  return false;

        uint256 publishedAt = epochPublishedTimestamp[epoch];
        if (publishedAt == 0) return false;
        if (!_hasReachedDelay(publishedAt, RECALL_DELAY)) return false;

        return _ds.epochEscrow[epoch] > 0;
    }

    function epochStats(uint256 epoch)
        external
        view
        returns (
            uint256 rootTotal,
            uint256 claimed,
            uint256 unclaimed,
            bool    recalled,
            uint256 publishedAt
        )
    {
        rootTotal   = _ds.epochRootTotal[epoch];
        claimed     = _ds.epochRootClaimedTotal[epoch];
        unclaimed   = _ds.epochEscrow[epoch];
        recalled    = _ds.epochRecalled[epoch];
        publishedAt = epochPublishedTimestamp[epoch];
    }

    function epochAccounting(uint256 epoch)
        external
        view
        returns (
            uint256 rootAllocated,
            uint256 rootClaimed,
            uint256 exclusionPaid,
            uint256 escrowUnclaimed,
            uint256 totalClaimed
        )
    {
        rootAllocated   = _ds.epochRootTotal[epoch];
        rootClaimed     = _ds.epochRootClaimedTotal[epoch];
        exclusionPaid   = _ds.epochExclusionPaidTotal[epoch];
        escrowUnclaimed = _ds.epochEscrow[epoch];
        totalClaimed    = _ds.epochClaimedTotal[epoch];
    }

    function globalAccounting()
        external
        view
        returns (
            uint256 escrowed,
            uint256 flaggedNormal,
            uint256 flaggedExclusion
        )
    {
        return (_ds.totalEscrowed, _ds.totalFlaggedNormal, _ds.totalFlaggedExclusion);
    }

    function solvencyCheck()
        external
        view
        returns (
            bool isSolvent,
            uint256 delta,
            uint256 expectedBalance,
            uint256 actualBalance
        )
    {
        actualBalance = token.balanceOf(address(this));
        expectedBalance = distributionPool +
            governanceReserve +
            _ds.exclusionRemediationReserve +
            _ds.accruedPatientFund +
            _ds.totalExclusionBonds +
            _totalCarriedEscrow +
            _ds.totalEscrowed +
            _ds.totalFlaggedNormal;

        if (actualBalance >= expectedBalance) {
            isSolvent = true;
            delta = actualBalance - expectedBalance;
        } else {
            isSolvent = false;
            delta = expectedBalance - actualBalance;
        }
    }

    function pharmacyEpochClaimed(uint256 epoch, address pharmacy)
        external
        view
        returns (uint256)
    {
        return _ds.pharmacyClaimedThisEpoch[epoch][pharmacy];
    }

    function rebateDepositCount()
        external
        view
        returns (uint256)
    {
        return _rebateDeposits.length;
    }

    function getRebateDeposit(uint256 index)
        external
        view
        returns (
            address depositor,
            uint256 amount,
            uint256 timestamp,
            string memory source
        )
    {
        if (index >= _rebateDeposits.length) revert OutOfRange();
        RebateDeposit storage d = _rebateDeposits[index];
        return (d.depositor, d.amount, d.timestamp, d.source);
    }

    function getPendingRoot(uint256 epoch)
        external
        view
        returns (
            bytes32 root,
            uint256 totalAmount,
            address proposer,
            uint256 proposedAt,
            uint256 expiresAt,
            bool    expired
        )
    {
        PendingRoot storage pr = pendingRoot[epoch];
        root        = pr.root;
        totalAmount = pr.totalAmount;
        proposer    = pr.proposer;
        proposedAt  = pr.proposedAt;
        expiresAt   = pr.proposedAt > 0 ? _deadlineAt(pr.proposedAt, ROOT_PROPOSAL_EXPIRY) : 0;
        expired     = pr.proposedAt > 0 && _hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY);
    }

    function bucketBalances()
        external
        view
        returns (
            uint256 distribution,
            uint256 governance,
            uint256 exclusion,
            uint256 totalDeposited
        )
    {
        return (distributionPool, governanceReserve, _ds.exclusionRemediationReserve, totalRebateDeposited);
    }

    // =========================================================
    // ROLE GETTERS (public visibility for off-chain tooling)
    // =========================================================

    function councilRole()       external pure returns (bytes32) { return COUNCIL_ROLE; }
    function rootConfirmerRole() external pure returns (bytes32) { return ROOT_CONFIRMER_ROLE; }
    function executorRole()      external pure returns (bytes32) { return EXECUTOR_ROLE; }
    function guardianRole()      external pure returns (bytes32) { return GUARDIAN_ROLE; }

    function getRecoverableStaleAmount() external view returns (uint256) {
        uint256 epoch = _ds.currentEpoch;
        if (_ds.epochMerkleRoot[epoch] != bytes32(0)) {
            return 0;
        }

        PendingRoot storage pr = pendingRoot[epoch];
        if (pr.proposedAt != 0 && !_hasPassedDelay(pr.proposedAt, ROOT_PROPOSAL_EXPIRY)) {
            return 0;
        }

        if (_hasReachedDelay(epochStartTimestamp, STALE_DISTRIBUTION_RECOVERY_DELAY)) {
            return distributionPool;
        }
        return 0;
    }
}
