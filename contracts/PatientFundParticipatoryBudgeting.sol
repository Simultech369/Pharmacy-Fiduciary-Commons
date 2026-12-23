// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

/**
 * @title  PatientFundParticipatoryBudgeting
 * @author Pharmacy Fiduciary Commons
 * @notice Governs the allocation of the Patient Fund matching pool using squared vote weights.
 *         Credential-gated voting enables community members to vote on local health projects.
 */
contract PatientFundParticipatoryBudgeting is AccessControl, EIP712, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;
    using ECDSA for bytes32;

    bytes32 public constant COUNCIL_ROLE = keccak256("COUNCIL_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    uint256 public constant MAX_PROJECTS_PER_ROUND = 50;
    uint256 public constant MAX_VOTERS_PER_BATCH = 200;
    uint256 public constant MATCH_RECLAIM_GRACE_PERIOD = 90 days;
    uint256 public constant MAX_PROJECT_TITLE_LENGTH = 160;

    uint256 public projectMatchingCapBps = 10000; // 100% default maximum share of the pool per project
    uint256 public constant MAX_BPS = 10000;
    bytes32 public constant REGISTRATION_TYPEHASH = keccak256(
        "VoterRegistration(uint256 roundId,address voter,uint256 nonce,bytes32 credentialHash,bytes32 policyVersion,uint256 deadline)"
    );
    bytes32 public constant CREDENTIAL_TYPEHASH = keccak256(
        "VoterCredential(uint256 roundId,address voter,uint256 nonce,bytes32 credentialHash,bytes32 policyVersion,uint256 deadline)"
    );
    bytes32 public constant ACCEPTED_CREDENTIAL_POLICY_VERSION = keccak256(
        "fiduciary-credential-policy-v1"
    );
    bytes32 public constant MOCK_ZK_PROOF_DOMAIN = keccak256(
        "fiduciary-mock-zk-proof-v1"
    );
    bytes32 public constant MOCK_ZK_VERIFIER_VERSION = keccak256(
        "fiduciary-mock-zk-verifier-v1"
    );
    bytes32 public constant MOCK_ZK_REGISTRATION_TYPEHASH = keccak256(
        "MockZKRegistration(uint256 roundId,address voter,bytes32 nullifier,bytes32 verifierVersion,bytes32 root)"
    );

    enum RoundState { Inactive, Active, Finalized }

    struct Project {
        string title;
        address recipient;
        uint256 voteCount;
        bool active;
    }

    struct ProjectProposal {
        string title;
        address recipient;
        uint256 supportCount;
        bool registered;
    }

    struct Round {
        uint256 matchingPool;
        RoundState state;
        uint256 projectCount;
        uint256 finalizedAt;
        uint256 freshMatchingPool;
        bool isZKMode;
    }

    IERC20 public immutable token;
    address public immutable council;
    uint256 public currentRound;
    address public relayerVerifier;
    address public mockZKVerifier;
    uint256 public recycledMatchingPool;
    uint256 public totalUnclaimedShares;
    uint256 public totalDebt;
    uint256 public subordinatedCouncilRefund;
    uint256 public claimableSubordinatedRefund;
    /// @notice Timestamp of the most recent transition from underbacked (`totalDebt > 0`) back to full
    ///         senior solvency (`outstanding == 0`). Intentionally global across all rounds so any
    ///         fund-wide solvency dip and cure restarts the full 90-day funded claim window in patients' favor.
    uint256 public lastFullSolvencyTimestamp;
    uint256 public seniorUnclaimedRound = 1;
    uint256 public maxShortfallForNewRound = type(uint256).max;

    // roundId -> Round details
    mapping(uint256 => Round) public rounds;
    
    // roundId => projectId => Project details
    mapping(uint256 => mapping(uint256 => Project)) public roundProjects;
    
    // roundId => voter => isRegistered
    mapping(uint256 => mapping(address => bool)) public registeredVoters;
    
    // roundId => voter => projectId => hasVoted
    mapping(uint256 => mapping(address => mapping(uint256 => bool))) public hasVoted;

    // roundId => voter => next relayer authorization nonce
    mapping(uint256 => mapping(address => uint256)) public registrationNonces;

    // roundId => nullifier => consumed in mock ZK-mode registration
    mapping(uint256 => mapping(bytes32 => bool)) public roundNullifiersUsed;

    // roundId => mock credential membership root accepted for ZK-mode registration
    mapping(uint256 => bytes32) public roundMockZKRoots;

    // roundId => projectId => matching share amount
    mapping(uint256 => mapping(uint256 => uint256)) public roundProjectShares;

    // roundId => remaining unclaimed shares in that round (for senior-round priority)
    mapping(uint256 => uint256) public roundUnclaimedTotal;

    // roundId => cumulative solvency shortfall first observed during round actions
    mapping(uint256 => uint256) public roundDeficit;

    // issuerAddress => isTrusted
    mapping(address => bool) public trustedCredentialIssuers;

    uint256 public projectSupportThreshold = 3;
    uint256 public maxProposalsPerVoter = 5;
    uint256 public maxProposalsPerRound = 200;
    uint256 public maxCommunityProjectsPerRound = 40;

    // roundId => proposalId => ProjectProposal details
    mapping(uint256 => mapping(uint256 => ProjectProposal)) public roundProposals;
    // roundId => proposalCount
    mapping(uint256 => uint256) public roundProposalCount;
    // roundId => voter => proposals submitted in round
    mapping(uint256 => mapping(address => uint256)) public voterProposalCount;
    // roundId => self-registered community projects in round
    mapping(uint256 => uint256) public communityProjectCount;
    // roundId => proposalId => voter => hasSupported
    mapping(uint256 => mapping(uint256 => mapping(address => bool))) public hasSupportedProposal;

    // =========================================================
    // EVENTS
    // =========================================================
    event TrustedCredentialIssuerUpdated(address indexed issuer, bool status);
    event RoundStarted(uint256 indexed roundId, uint256 matchingPool);
    event UnderbackedRoundStarted(uint256 indexed roundId, uint256 priorShortfall);
    event MaxShortfallForNewRoundUpdated(uint256 newCeiling);
    event RoundFinalized(uint256 indexed roundId, uint256 totalWeight);
    event ProjectRegistered(uint256 indexed roundId, uint256 indexed projectId, string title, address recipient);
    event VoterRegistered(uint256 indexed roundId, address indexed voter, bool status);
    event RegistrationAuthorizationUsed(
        uint256 indexed roundId,
        address indexed voter,
        bytes32 indexed credentialHash,
        bytes32 policyVersion,
        uint256 deadline
    );
    event MockZKRegistrationUsed(uint256 indexed roundId, bytes32 indexed nullifier);
    event VoteCast(uint256 indexed roundId, uint256 indexed projectId, address indexed voter);
    event MatchDistributed(uint256 indexed roundId, uint256 indexed projectId, address indexed recipient, uint256 amount);
    event PartialMatchClaimed(
        uint256 indexed roundId,
        uint256 indexed projectId,
        address indexed recipient,
        uint256 paidAmount,
        uint256 remainingShare
    );
    event MatchShareReclaimed(uint256 indexed roundId, uint256 indexed projectId, address indexed recipient, uint256 amount);
    event RecycledMatchingPoolApplied(uint256 indexed roundId, uint256 amount);
    event ExternalPatientFundsApplied(uint256 indexed roundId, uint256 amount);
    event RelayerVerifierUpdated(address indexed newVerifier);
    event MockZKVerifierUpdated(address indexed newVerifier);
    event MockZKRootUpdated(uint256 indexed roundId, bytes32 indexed root);
    event Sweep(address indexed tokenAddr, address indexed recipient, uint256 amount);
    event ProjectProposed(uint256 indexed roundId, uint256 indexed proposalId, string title, address indexed recipient);
    event ProposalSupported(uint256 indexed roundId, uint256 indexed proposalId, address indexed supporter, uint256 currentSupport);
    event ProjectSupportThresholdUpdated(uint256 newThreshold);
    event ProposalLimitsUpdated(uint256 maxPerVoter, uint256 maxPerRound, uint256 maxCommunityProjects);
    event ProjectMatchingCapUpdated(uint256 newCapBps);
    event ProjectMatchingCapSurplusRecycled(uint256 indexed roundId, uint256 amount);
    event LowBalanceDetected(uint256 requested, uint256 actual);
    event DebtQueued(uint256 indexed roundId, uint256 amount);
    event DebtSettled(uint256 indexed roundId, uint256 amount);
    event ShortfallObserved(uint256 indexed roundId, uint256 delta, uint256 newShortfall);
    event ShortfallReduced(uint256 indexed roundId, uint256 delta, uint256 newShortfall, bool causalTopUp);
    event CouncilRefundSubordinated(uint256 indexed roundId, uint256 unpaidAmount);
    event SubordinatedCouncilRefundClaimed(address indexed councilRecipient, uint256 paidAmount, uint256 remainingSubordinated);
    event SolvencyToppedUp(
        address indexed funder,
        uint256 indexed roundId,
        uint256 totalAmount,
        uint256 patientShortfallCured,
        uint256 councilSubordinatedFunded
    );

    // =========================================================
    // CUSTOM ERRORS
    // =========================================================
    error InvalidAddress();
    error ZeroAmount();
    error NotActive();
    error AlreadyVoted();
    error ProjectInactive();
    error Unauthorized();
    error WrongRoundState();
    error ArrayEmpty();
    error BatchTooLarge();
    error AuthorizationExpired();
    error InvalidAuthorizationMetadata();
    error UnsupportedCredentialPolicy();
    error ProjectLimitReached();
    error RoundAlreadyActive();
    error CannotSweepMatchingToken();
    error GuardianMustDifferFromCouncil();
    error ProposalAlreadyRegistered();
    error AlreadySupported();
    error ProposalDoesNotExist();
    error ReclaimGracePeriodNotElapsed();
    error ReclaimTolledWhileInsolvent(uint256 requiredShare, uint256 availableBalance);
    error SeniorRoundClaimsPending(uint256 seniorRoundId, uint256 requestedRoundId);
    error ShortfallExceedsNewRoundCeiling(uint256 currentShortfall, uint256 ceiling);
    error InsufficientContractBalance(uint256 requested, uint256 actual);
    error InsufficientSolvencyBalance(uint256 required, uint256 actual);
    error TokenTransferAmountMismatch(uint256 expected, uint256 actual);
    error GovernanceRoleSeparationViolation();
    error RoundModeMismatch();
    error NullifierAlreadyUsed();
    error InvalidProof();
    error InvalidCap();
    error TitleTooLong();
    error ProposalLimitExceeded();
    error CommunityProjectLimitReached();
    error InvalidSupportThreshold();
    error InvalidProposalLimits();

    // =========================================================
    // CONSTRUCTOR
    // =========================================================
    constructor(address _token, address _council, address _guardian)
        EIP712("Pharmacy Fiduciary Commons", "1")
    {
        if (_token == address(0)) revert InvalidAddress();
        if (_council == address(0)) revert InvalidAddress();
        if (_guardian == address(0)) revert InvalidAddress();
        if (_guardian == _council) revert GuardianMustDifferFromCouncil();

        token = IERC20(_token);
        council = _council;
        lastFullSolvencyTimestamp = block.timestamp;
        _grantRole(DEFAULT_ADMIN_ROLE, _council);
        _grantRole(COUNCIL_ROLE, _council);
        _grantRole(GUARDIAN_ROLE, _guardian);
    }

    function _grantRole(bytes32 role, address account) internal override {
        if (
            (role == GUARDIAN_ROLE && (hasRole(COUNCIL_ROLE, account) || hasRole(DEFAULT_ADMIN_ROLE, account))) ||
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

    function _pullExactMatchingTokens(address from, uint256 amount) private {
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(from, address(this), amount);
        uint256 balanceAfter = token.balanceOf(address(this));
        uint256 received = balanceAfter >= balanceBefore ? balanceAfter - balanceBefore : 0;
        if (received != amount) {
            revert TokenTransferAmountMismatch(amount, received);
        }
    }

    // =========================================================
    // ROUND ADMINISTRATION (COUNCIL ONLY)
    // =========================================================

    function setMaxShortfallForNewRound(uint256 newCeiling) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        maxShortfallForNewRound = newCeiling;
        emit MaxShortfallForNewRoundUpdated(newCeiling);
    }

    function startRound(uint256 matchingPoolAmount) external nonReentrant onlyRole(COUNCIL_ROLE) whenNotPaused {
        _startRound(matchingPoolAmount, false);
    }

    function startZKRound(uint256 matchingPoolAmount) external nonReentrant onlyRole(COUNCIL_ROLE) whenNotPaused {
        _startRound(matchingPoolAmount, true);
    }

    function _startRound(uint256 matchingPoolAmount, bool isZKMode) internal {
        uint256 recycled = recycledMatchingPool;
        uint256 recordedRecycled = recycled;
        if (currentRound > 0 && rounds[currentRound].state != RoundState.Finalized) {
            revert RoundAlreadyActive();
        }

        uint256 roundId = currentRound + 1;
        uint256 requiredExisting = totalUnclaimedShares + recycled;
        uint256 patientBefore = _patientAvailableLiquidity();
        _syncSolvencyDebt(roundId, requiredExisting, patientBefore);

        if (patientBefore < requiredExisting) {
            uint256 priorShortfall = requiredExisting - patientBefore;
            if (priorShortfall > maxShortfallForNewRound) {
                revert ShortfallExceedsNewRoundCeiling(priorShortfall, maxShortfallForNewRound);
            }
            emit UnderbackedRoundStarted(roundId, priorShortfall);
        }

        uint256 externalSurplus = patientBefore > requiredExisting ? patientBefore - requiredExisting : 0;
        if (externalSurplus > 0) {
            recycled += externalSurplus;
            emit ExternalPatientFundsApplied(roundId, externalSurplus);
        }
        if (matchingPoolAmount == 0 && recycled == 0) revert ZeroAmount();

        recycledMatchingPool = 0;

        // Pull fresh funds before publishing the round so callbacks cannot observe a half-open round.
        if (matchingPoolAmount > 0) {
            _pullExactMatchingTokens(msg.sender, matchingPoolAmount);
        }
        uint256 totalMatchingPool = matchingPoolAmount + recycled;
        currentRound = roundId;
        if (recordedRecycled > 0) {
            emit RecycledMatchingPoolApplied(roundId, recordedRecycled);
        }

        rounds[roundId] = Round({
            matchingPool: totalMatchingPool,
            state: RoundState.Active,
            projectCount: 0,
            finalizedAt: 0,
            freshMatchingPool: matchingPoolAmount,
            isZKMode: isZKMode
        });

        emit RoundStarted(roundId, totalMatchingPool);
    }

    function setRelayerVerifier(address _newVerifier) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (_newVerifier == address(0)) revert InvalidAddress();
        relayerVerifier = _newVerifier;
        emit RelayerVerifierUpdated(_newVerifier);
    }

    function setMockZKVerifier(address _newVerifier) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (_newVerifier == address(0)) revert InvalidAddress();
        mockZKVerifier = _newVerifier;
        emit MockZKVerifierUpdated(_newVerifier);
    }

    function setRoundMockZKRoot(uint256 roundId, bytes32 root) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (!rounds[roundId].isZKMode) revert RoundModeMismatch();
        if (root == bytes32(0)) revert InvalidAuthorizationMetadata();
        roundMockZKRoots[roundId] = root;
        emit MockZKRootUpdated(roundId, root);
    }

    function setTrustedCredentialIssuer(address issuer, bool status) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (issuer == address(0)) revert InvalidAddress();
        trustedCredentialIssuers[issuer] = status;
        emit TrustedCredentialIssuerUpdated(issuer, status);
    }

    function registerVoter(uint256 roundId, address voter, bool status) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (voter == address(0)) revert InvalidAddress();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (rounds[roundId].isZKMode && status) revert RoundModeMismatch();

        registeredVoters[roundId][voter] = status;
        registrationNonces[roundId][voter] += 1;
        emit VoterRegistered(roundId, voter, status);
    }

    function registerVotersBatch(uint256 roundId, address[] calldata voters) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        uint256 count = voters.length;
        if (count == 0) revert ArrayEmpty();
        if (count > MAX_VOTERS_PER_BATCH) revert BatchTooLarge();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (rounds[roundId].isZKMode) revert RoundModeMismatch();

        for (uint256 i = 0; i < count; i++) {
            address voter = voters[i];
            if (voter == address(0)) revert InvalidAddress();
            registeredVoters[roundId][voter] = true;
            registrationNonces[roundId][voter] += 1;
            emit VoterRegistered(roundId, voter, true);
        }
    }

    function registerVoterWithSignature(
        uint256 roundId,
        address voter,
        bytes32 credentialHash,
        bytes32 policyVersion,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (voter == address(0)) revert InvalidAddress();
        if (msg.sender != voter) revert Unauthorized();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (rounds[roundId].isZKMode) revert RoundModeMismatch();
        if (relayerVerifier == address(0)) revert InvalidAddress();
        if (credentialHash == bytes32(0) || policyVersion == bytes32(0)) {
            revert InvalidAuthorizationMetadata();
        }
        if (policyVersion != ACCEPTED_CREDENTIAL_POLICY_VERSION) {
            revert UnsupportedCredentialPolicy();
        }
        if (block.timestamp > deadline) revert AuthorizationExpired();

        // EIP-712 binds the authorization to this deployment and chain through the
        // domain separator while keeping the policy fields readable to wallets.
        uint256 nonce = registrationNonces[roundId][voter];
        bytes32 structHash = keccak256(
            abi.encode(
                REGISTRATION_TYPEHASH,
                roundId,
                voter,
                nonce,
                credentialHash,
                policyVersion,
                deadline
            )
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        if (!SignatureChecker.isValidSignatureNow(relayerVerifier, digest, signature)) {
            revert Unauthorized();
        }

        registrationNonces[roundId][voter] = nonce + 1;
        registeredVoters[roundId][voter] = true;
        emit VoterRegistered(roundId, voter, true);
        emit RegistrationAuthorizationUsed(roundId, voter, credentialHash, policyVersion, deadline);
    }

    /**
     * @notice Allows a voter to self-register by presenting a credential signed by a trusted issuer.
     * @dev Issuer signatures bind chain ID, contract address, voter, round,
     *      current nonce, credential hash, policy version, and deadline. Council
     *      registration/revocation advances the nonce and invalidates outstanding
     *      issuer signatures.
     */
    function registerVoterWithCredential(
        uint256 roundId,
        bytes32 credentialHash,
        bytes32 policyVersion,
        uint256 deadline,
        bytes calldata issuerSignature
    ) external whenNotPaused {
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (rounds[roundId].isZKMode) revert RoundModeMismatch();
        if (credentialHash == bytes32(0) || policyVersion == bytes32(0)) {
            revert InvalidAuthorizationMetadata();
        }
        if (policyVersion != ACCEPTED_CREDENTIAL_POLICY_VERSION) {
            revert UnsupportedCredentialPolicy();
        }
        if (block.timestamp > deadline) revert AuthorizationExpired();

        // EIP-712 binds the authorization to this deployment and chain through the
        // domain separator while keeping the policy fields readable to wallets.
        uint256 nonce = registrationNonces[roundId][msg.sender];
        bytes32 structHash = keccak256(
            abi.encode(
                CREDENTIAL_TYPEHASH,
                roundId,
                msg.sender,
                nonce,
                credentialHash,
                policyVersion,
                deadline
            )
        );
        address issuer = _hashTypedDataV4(structHash).recover(issuerSignature);

        if (!trustedCredentialIssuers[issuer]) revert Unauthorized();

        registeredVoters[roundId][msg.sender] = true;
        registrationNonces[roundId][msg.sender] = nonce + 1;
        emit VoterRegistered(roundId, msg.sender, true);
        emit RegistrationAuthorizationUsed(roundId, msg.sender, credentialHash, policyVersion, deadline);
    }

    /**
     * @notice Mock ZK registration path used to prove nullifier-mode semantics before real circuits.
     * @dev This does not provide production privacy: msg.sender and transaction metadata remain public.
     *      The mock proof only anchors the expected public input shape for tests and future verifier design.
     */
    function registerVoterWithMockZK(
        uint256 roundId,
        bytes32 nullifier,
        bytes calldata proof
    ) external whenNotPaused {
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (!rounds[roundId].isZKMode) revert RoundModeMismatch();
        if (nullifier == bytes32(0)) revert InvalidAuthorizationMetadata();
        if (mockZKVerifier == address(0)) revert InvalidAddress();
        if (roundMockZKRoots[roundId] == bytes32(0)) revert InvalidAuthorizationMetadata();
        if (roundNullifiersUsed[roundId][nullifier]) revert NullifierAlreadyUsed();
        if (!_isValidMockZKProof(roundId, msg.sender, nullifier, proof)) revert InvalidProof();

        roundNullifiersUsed[roundId][nullifier] = true;
        registeredVoters[roundId][msg.sender] = true;
        emit MockZKRegistrationUsed(roundId, nullifier);
    }

    function _isValidMockZKProof(
        uint256 roundId,
        address voter,
        bytes32 nullifier,
        bytes calldata proof
    ) internal view returns (bool) {
        bytes32 expectedProofHash = keccak256(
            abi.encode(
                MOCK_ZK_REGISTRATION_TYPEHASH,
                roundId,
                voter,
                nullifier,
                MOCK_ZK_VERIFIER_VERSION,
                roundMockZKRoots[roundId]
            )
        );
        bytes32 digest = _hashTypedDataV4(expectedProofHash);
        return SignatureChecker.isValidSignatureNow(mockZKVerifier, digest, proof);
    }

    function updateProjectMatchingCap(uint256 newCapBps) external onlyRole(COUNCIL_ROLE) {
        if (newCapBps == 0 || newCapBps > MAX_BPS) revert InvalidCap();
        projectMatchingCapBps = newCapBps;
        emit ProjectMatchingCapUpdated(newCapBps);
    }

    function setProjectSupportThreshold(uint256 threshold) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (threshold == 0) revert InvalidSupportThreshold();
        projectSupportThreshold = threshold;
        emit ProjectSupportThresholdUpdated(threshold);
    }

    function setProposalLimits(
        uint256 _maxPerVoter,
        uint256 _maxPerRound,
        uint256 _maxCommunityProjects
    ) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (
            _maxPerVoter == 0 ||
            _maxPerVoter > 50 ||
            _maxPerRound < _maxPerVoter ||
            _maxPerRound > 500 ||
            _maxCommunityProjects > MAX_PROJECTS_PER_ROUND
        ) {
            revert InvalidProposalLimits();
        }
        maxProposalsPerVoter = _maxPerVoter;
        maxProposalsPerRound = _maxPerRound;
        maxCommunityProjectsPerRound = _maxCommunityProjects;
        emit ProposalLimitsUpdated(_maxPerVoter, _maxPerRound, _maxCommunityProjects);
    }

    /**
     * @notice Allows a registered voter to propose a new project for the active round.
     */
    function proposeProject(uint256 roundId, string calldata title, address recipient) external whenNotPaused {
        if (!registeredVoters[roundId][msg.sender]) revert Unauthorized();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (recipient == address(0)) revert InvalidAddress();
        uint256 titleLen = bytes(title).length;
        if (titleLen == 0) revert InvalidAddress();
        if (titleLen > MAX_PROJECT_TITLE_LENGTH) revert TitleTooLong();

        uint256 proposalId = roundProposalCount[roundId];
        if (proposalId >= maxProposalsPerRound) revert ProposalLimitExceeded();
        uint256 voterCount = voterProposalCount[roundId][msg.sender];
        if (voterCount >= maxProposalsPerVoter) revert ProposalLimitExceeded();

        voterProposalCount[roundId][msg.sender] = voterCount + 1;
        roundProposals[roundId][proposalId] = ProjectProposal({
            title: title,
            recipient: recipient,
            supportCount: 0,
            registered: false
        });

        roundProposalCount[roundId] = proposalId + 1;

        emit ProjectProposed(roundId, proposalId, title, recipient);
    }

    /**
     * @notice Allows a registered voter to support a proposed project.
     *         Once a proposal reaches the projectSupportThreshold, it is registered.
     */
    function supportProposal(uint256 roundId, uint256 proposalId) external whenNotPaused {
        if (!registeredVoters[roundId][msg.sender]) revert Unauthorized();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();
        if (proposalId >= roundProposalCount[roundId]) revert ProposalDoesNotExist();

        ProjectProposal storage prop = roundProposals[roundId][proposalId];
        if (prop.registered) revert ProposalAlreadyRegistered();
        if (hasSupportedProposal[roundId][proposalId][msg.sender]) revert AlreadySupported();

        hasSupportedProposal[roundId][proposalId][msg.sender] = true;
        prop.supportCount += 1;

        emit ProposalSupported(roundId, proposalId, msg.sender, prop.supportCount);

        if (prop.supportCount >= projectSupportThreshold) {
            if (communityProjectCount[roundId] >= maxCommunityProjectsPerRound) {
                revert CommunityProjectLimitReached();
            }
            string memory title = prop.title;
            address recipient = prop.recipient;
            prop.registered = true;
            communityProjectCount[roundId] += 1;
            _registerProject(roundId, title, recipient);
        }
    }

    function registerProject(uint256 roundId, string calldata title, address recipient) external onlyRole(COUNCIL_ROLE) whenNotPaused {
        if (recipient == address(0)) revert InvalidAddress();
        if (bytes(title).length == 0) revert InvalidAddress();
        if (rounds[roundId].state != RoundState.Active) revert WrongRoundState();

        _registerProject(roundId, title, recipient);
    }

    function _registerProject(uint256 roundId, string memory title, address recipient) internal {
        Round storage r = rounds[roundId];
        if (r.projectCount >= MAX_PROJECTS_PER_ROUND) revert ProjectLimitReached();
        uint256 projectId = r.projectCount;

        roundProjects[roundId][projectId] = Project({
            title: title,
            recipient: recipient,
            voteCount: 0,
            active: true
        });

        r.projectCount += 1;

        emit ProjectRegistered(roundId, projectId, title, recipient);
    }

    // =========================================================
    // VOTING (REGISTERED VOTERS ONLY)
    // =========================================================

    function castVote(uint256 roundId, uint256 projectId) external whenNotPaused {
        if (!registeredVoters[roundId][msg.sender]) revert Unauthorized();
        
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Active) revert NotActive();
        if (projectId >= r.projectCount) revert ProjectInactive();

        Project storage p = roundProjects[roundId][projectId];
        if (!p.active) revert ProjectInactive();
        if (hasVoted[roundId][msg.sender][projectId]) revert AlreadyVoted();

        hasVoted[roundId][msg.sender][projectId] = true;
        p.voteCount += 1;

        emit VoteCast(roundId, projectId, msg.sender);
    }

    // =========================================================
    // FINALIZATION & SQUARED VOTE-WEIGHT PAYOUT
    // =========================================================

    /**
     * @notice Finalizes the voting round, calculates squared vote weights, and distributes matching pool.
     * @dev    Weight of project i is (votes_i)^2. Proportional share is Weight_i / TotalWeight.
     *         If totalWeight is 0, only fresh council-funded liquidity is returned to council; recycled
     *         and externally routed patient-fund liquidity remains patient-bound for future rounds.
     */
    function _advanceSeniorRound() internal {
        uint256 maxR = currentRound;
        uint256 cursor = seniorUnclaimedRound;
        if (cursor == 0) {
            cursor = 1;
        }
        while (
            cursor <= maxR &&
            rounds[cursor].finalizedAt > 0 &&
            roundUnclaimedTotal[cursor] == 0
        ) {
            unchecked {
                cursor += 1;
            }
        }
        seniorUnclaimedRound = cursor;
    }

    function _patientAvailableLiquidity() internal view returns (uint256) {
        uint256 bal = token.balanceOf(address(this));
        return bal > claimableSubordinatedRefund ? bal - claimableSubordinatedRefund : 0;
    }

    function _computeCouncilRefundSplit(uint256 councilRefund, uint256 rawBalance)
        internal
        view
        returns (uint256 paid, uint256 unpaid, uint256 availableForCouncil)
    {
        uint256 seniorReq = totalUnclaimedShares + recycledMatchingPool + claimableSubordinatedRefund;
        availableForCouncil = rawBalance > seniorReq ? rawBalance - seniorReq : 0;
        paid = councilRefund <= availableForCouncil ? councilRefund : availableForCouncil;
        unpaid = councilRefund - paid;
    }

    function finalizeRound(uint256 roundId) external nonReentrant onlyRole(COUNCIL_ROLE) whenNotPaused {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Active) revert WrongRoundState();

        uint256 pool = r.matchingPool;
        uint256 rawBalance = token.balanceOf(address(this));
        _syncSolvencyDebt(roundId, totalUnclaimedShares + pool, rawBalance > claimableSubordinatedRefund ? rawBalance - claimableSubordinatedRefund : 0);

        uint256 count = r.projectCount;
        uint256 totalWeight = _totalSquaredWeight(roundId, count);

        r.state = RoundState.Finalized;
        r.finalizedAt = block.timestamp;

        uint256 councilRefundRequested = 0;

        if (totalWeight == 0) {
            uint256 fresh = r.freshMatchingPool;
            uint256 recycled = pool - fresh;
            if (recycled > 0) {
                recycledMatchingPool += recycled;
            }
            councilRefundRequested = fresh;
        } else {
            (uint256 distributed, uint256 cappedSurplus) = _recordFinalizedShares(
                roundId,
                count,
                pool,
                totalWeight
            );
            totalUnclaimedShares += distributed;
            roundUnclaimedTotal[roundId] = distributed;

            if (cappedSurplus > 0) {
                recycledMatchingPool += cappedSurplus;
                emit ProjectMatchingCapSurplusRecycled(roundId, cappedSurplus);
            }

            if (pool > distributed + cappedSurplus) {
                uint256 dust = pool - distributed - cappedSurplus;
                councilRefundRequested = (dust * r.freshMatchingPool) / pool;
                uint256 recycledRefund = dust - councilRefundRequested;
                if (recycledRefund > 0) {
                    recycledMatchingPool += recycledRefund;
                }
            }
        }

        _advanceSeniorRound();

        uint256 paidCouncilRefund = 0;
        if (councilRefundRequested > 0) {
            (uint256 paid, uint256 unpaid, uint256 avail) = _computeCouncilRefundSplit(councilRefundRequested, rawBalance);
            paidCouncilRefund = paid;
            if (unpaid > 0) {
                subordinatedCouncilRefund += unpaid;
                emit LowBalanceDetected(councilRefundRequested, avail);
                emit CouncilRefundSubordinated(roundId, unpaid);
            }
        }

        uint256 postPatientBal = rawBalance > paidCouncilRefund + claimableSubordinatedRefund
            ? rawBalance - paidCouncilRefund - claimableSubordinatedRefund
            : 0;
        _syncSolvencyDebt(roundId, requiredSolvencyBalance(), postPatientBal);

        emit RoundFinalized(roundId, totalWeight);

        if (paidCouncilRefund > 0) {
            token.safeTransfer(council, paidCouncilRefund);
        }
    }

    /**
     * @notice Allows claiming calculated matching pool shares in full for a finalized round.
     * @dev    Under scarce liquidity (`currentSolvencyShortfall() > 0`), enforces senior-round
     *         ordering (`SD-01`) so newer rounds cannot drain funds ahead of earlier unpaid rounds.
     */
    function claimMatchShare(uint256 roundId, uint256 projectId) external nonReentrant whenNotPaused {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Finalized) revert WrongRoundState();
        if (projectId >= r.projectCount) revert ProjectInactive();

        uint256 share = roundProjectShares[roundId][projectId];
        if (share == 0) revert ZeroAmount();

        address recipient = roundProjects[roundId][projectId].recipient;
        if (recipient == address(0)) revert ProjectInactive();

        _advanceSeniorRound();
        if (currentSolvencyShortfall() > 0 && roundId > seniorUnclaimedRound) {
            revert SeniorRoundClaimsPending(seniorUnclaimedRound, roundId);
        }

        uint256 patientBal = _patientAvailableLiquidity();
        if (patientBal < share) {
            emit LowBalanceDetected(share, patientBal);
            revert InsufficientContractBalance(share, patientBal);
        }

        roundProjectShares[roundId][projectId] = 0;
        roundUnclaimedTotal[roundId] -= share;
        totalUnclaimedShares -= share;
        _advanceSeniorRound();

        _syncSolvencyDebt(roundId, requiredSolvencyBalance(), patientBal - share);
        emit MatchDistributed(roundId, projectId, recipient, share);

        token.safeTransfer(recipient, share);
    }

    /**
     * @notice Allows a project in the senior payable round to claim available partial liquidity (`SD-01`),
     *         leaving the remaining unpaid share intact in `roundProjectShares` until topped up.
     */
    function claimMatchSharePartial(uint256 roundId, uint256 projectId)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 paid, uint256 remainingShare)
    {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Finalized) revert WrongRoundState();
        if (projectId >= r.projectCount) revert ProjectInactive();

        uint256 share = roundProjectShares[roundId][projectId];
        if (share == 0) revert ZeroAmount();

        address recipient = roundProjects[roundId][projectId].recipient;
        if (recipient == address(0)) revert ProjectInactive();

        _advanceSeniorRound();
        if (currentSolvencyShortfall() > 0 && roundId > seniorUnclaimedRound) {
            revert SeniorRoundClaimsPending(seniorUnclaimedRound, roundId);
        }

        uint256 patientBal = _patientAvailableLiquidity();
        if (patientBal == 0) {
            emit LowBalanceDetected(share, 0);
            revert InsufficientContractBalance(share, 0);
        }

        paid = share <= patientBal ? share : patientBal;
        remainingShare = share - paid;

        roundProjectShares[roundId][projectId] = remainingShare;
        roundUnclaimedTotal[roundId] -= paid;
        totalUnclaimedShares -= paid;
        _advanceSeniorRound();

        _syncSolvencyDebt(roundId, requiredSolvencyBalance(), patientBal - paid);
        emit MatchDistributed(roundId, projectId, recipient, paid);
        if (remainingShare > 0) {
            emit PartialMatchClaimed(roundId, projectId, recipient, paid, remainingShare);
        }

        token.safeTransfer(recipient, paid);
    }

    /**
     * @notice Reclaims an unclaimed finalized project share after a full 90-day FUNDED claim window (`SD-04`).
     * @dev    Tolls reclaim whenever the share is currently unpayable (`patientBal < share`) or within
     *         90 days of solvency restoration (`max(r.finalizedAt, lastFullSolvencyTimestamp)`).
     *         `lastFullSolvencyTimestamp` is intentionally global across rounds so any fund-wide solvency
     *         dip and cure restarts the full 90-day window for all finalized rounds in patients' favor.
     */
    function reclaimUnclaimedMatchShare(uint256 roundId, uint256 projectId)
        external
        nonReentrant
        onlyRole(COUNCIL_ROLE)
        whenNotPaused
    {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Finalized) revert WrongRoundState();
        if (projectId >= r.projectCount) revert ProjectInactive();

        uint256 share = roundProjectShares[roundId][projectId];
        if (share == 0) revert ZeroAmount();

        address recipient = roundProjects[roundId][projectId].recipient;
        if (recipient == address(0)) revert ProjectInactive();

        _advanceSeniorRound();
        uint256 patientBal = _patientAvailableLiquidity();
        if (patientBal < share || (currentSolvencyShortfall() > 0 && roundId > seniorUnclaimedRound)) {
            emit LowBalanceDetected(share, patientBal);
            revert ReclaimTolledWhileInsolvent(share, patientBal);
        }

        _syncSolvencyDebt(roundId, requiredSolvencyBalance(), patientBal);

        uint256 fundedWindowStart = lastFullSolvencyTimestamp > r.finalizedAt
            ? lastFullSolvencyTimestamp
            : r.finalizedAt;
        if (!_hasReachedDelay(fundedWindowStart, MATCH_RECLAIM_GRACE_PERIOD)) {
            revert ReclaimGracePeriodNotElapsed();
        }

        roundProjectShares[roundId][projectId] = 0;
        roundUnclaimedTotal[roundId] -= share;
        totalUnclaimedShares -= share;
        recycledMatchingPool += share;
        _advanceSeniorRound();

        _syncSolvencyDebt(roundId, requiredSolvencyBalance(), patientBal);

        emit MatchShareReclaimed(roundId, projectId, recipient, share);
    }

    /**
     * @notice Explicit patient-bound solvency top-up (`SD-09` + `SD-07`), defaulting `fundSubordinated` to `false`.
     * @dev    Cures senior patient shortfall (`causalTopUp = true`) and keeps 100% of any excess with patients
     *         without unlocking `claimableSubordinatedRefund`. Call the 3-argument overload with
     *         `fundSubordinated = true` only when intentionally funding council's subordinated refund.
     */
    function topUpSolvency(uint256 amount, uint256 roundId)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 patientShortfallCured, uint256 councilSubordinatedFunded)
    {
        return _topUpSolvency(amount, roundId, false);
    }

    /**
     * @notice Explicit solvency top-up with opt-in `fundSubordinated` flag (`SD-09` + `SD-03` + `SD-07`).
     * @dev    Senior patient shortfall is always cured 100% first (`causalTopUp = true`). Only when
     *         `fundSubordinated == true` does remaining excess up to unfunded `subordinatedCouncilRefund`
     *         unlock `claimableSubordinatedRefund`; otherwise all excess remains patient-bound.
     *         Passive `token.transfer` inflows never unlock council refunds and remain 100% patient-bound.
     */
    function topUpSolvency(uint256 amount, uint256 roundId, bool fundSubordinated)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 patientShortfallCured, uint256 councilSubordinatedFunded)
    {
        return _topUpSolvency(amount, roundId, fundSubordinated);
    }

    function _topUpSolvency(uint256 amount, uint256 roundId, bool fundSubordinated)
        internal
        returns (uint256 patientShortfallCured, uint256 councilSubordinatedFunded)
    {
        if (amount == 0) revert ZeroAmount();
        uint256 effRound = roundId > 0 ? roundId : (currentRound > 0 ? currentRound : 1);

        uint256 rawBefore = token.balanceOf(address(this));
        uint256 patientBefore = rawBefore > claimableSubordinatedRefund
            ? rawBefore - claimableSubordinatedRefund
            : 0;
        uint256 req = requiredSolvencyBalance();
        uint256 shortBefore = req > patientBefore ? req - patientBefore : 0;
        if (shortBefore > 0) {
            _syncSolvencyDebt(effRound, req, patientBefore);
        }
        uint256 expectedPatientAfter = patientBefore + amount;

        uint256 shortAfter = _syncSolvencyDebtWithCause(effRound, req, expectedPatientAfter, true);
        patientShortfallCured = shortBefore - shortAfter;

        if (fundSubordinated) {
            uint256 remainingTopUp = amount - patientShortfallCured;
            uint256 unfundedSub = subordinatedCouncilRefund - claimableSubordinatedRefund;
            if (remainingTopUp > 0 && unfundedSub > 0) {
                councilSubordinatedFunded = remainingTopUp <= unfundedSub ? remainingTopUp : unfundedSub;
                claimableSubordinatedRefund += councilSubordinatedFunded;
            }
        }

        emit SolvencyToppedUp(msg.sender, effRound, amount, patientShortfallCured, councilSubordinatedFunded);

        _pullExactMatchingTokens(msg.sender, amount);
    }

    /**
     * @notice Allows council to withdraw subordinated fresh/dust refunds ONLY after explicit
     *         opt-in `topUpSolvency(..., true)` has cured 100% of senior community/patient obligations (`SD-02` & `SD-03`).
     */
    function claimSubordinatedCouncilRefund()
        external
        nonReentrant
        onlyRole(COUNCIL_ROLE)
        whenNotPaused
        returns (uint256 paid)
    {
        uint256 claimable = claimableSubordinatedRefund;
        if (claimable == 0) revert ZeroAmount();

        uint256 seniorReq = requiredSolvencyBalance();
        uint256 rawBal = token.balanceOf(address(this));
        uint256 maxSafe = rawBal > seniorReq ? rawBal - seniorReq : 0;
        paid = claimable <= maxSafe ? claimable : maxSafe;
        if (paid == 0) {
            revert InsufficientSolvencyBalance(seniorReq + 1, rawBal);
        }

        claimableSubordinatedRefund = claimable - paid;
        subordinatedCouncilRefund -= paid;

        emit SubordinatedCouncilRefundClaimed(council, paid, subordinatedCouncilRefund);

        token.safeTransfer(council, paid);
    }

    function previewFinalize(uint256 roundId)
        external
        view
        returns (
            address[] memory projects,
            uint256[] memory expectedShares,
            uint256 actualBalance,
            uint256 totalRequiredAfterFinalize,
            bool isSufficient
        )
    {
        return _previewFinalize(roundId);
    }

    function dryRunFinalize(uint256 roundId)
        external
        view
        returns (
            address[] memory projects,
            uint256[] memory expectedShares,
            uint256 actualBalance,
            uint256 totalRequiredAfterFinalize,
            bool isSufficient
        )
    {
        return _previewFinalize(roundId);
    }

    /**
     * @notice Explicit finalization preview (`SD-08`) separating lifecycle execution (`canFinalizeWithoutRevert`)
     *         from pre-finalize backing (`isFullyBackedPreFinalize`), post-finalize patient shortfall,
     *         and junior council refund subordination (`SD-02` / `SD-03`).
     */
    function previewFinalizeDetailed(uint256 roundId)
        external
        view
        returns (
            bool canFinalizeWithoutRevert,
            bool isFullyBackedPreFinalize,
            uint256 postFinalizePatientShortfall,
            uint256 councilRefundPayableNow,
            uint256 councilRefundSubordinated
        )
    {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Active) revert WrongRoundState();

        uint256 pool = r.matchingPool;
        uint256 count = r.projectCount;
        uint256 totalWeight = _totalSquaredWeight(roundId, count);

        uint256 distributed = 0;
        uint256 recycledDelta = 0;
        uint256 councilRefundReq = 0;

        if (totalWeight == 0) {
            councilRefundReq = r.freshMatchingPool;
            recycledDelta = pool - councilRefundReq;
        } else {
            address[] memory tmpP = new address[](count);
            uint256[] memory tmpS = new uint256[](count);
            uint256 cappedSurplus;
            (distributed, cappedSurplus) = _fillPreviewShares(roundId, count, pool, tmpP, tmpS);
            recycledDelta = cappedSurplus;
            if (pool > distributed + cappedSurplus) {
                uint256 dust = pool - distributed - cappedSurplus;
                councilRefundReq = (dust * r.freshMatchingPool) / pool;
                recycledDelta += dust - councilRefundReq;
            }
        }

        uint256 rawBal = token.balanceOf(address(this));
        uint256 patientBal = rawBal > claimableSubordinatedRefund ? rawBal - claimableSubordinatedRefund : 0;
        uint256 postPatientReq = totalUnclaimedShares + recycledMatchingPool + distributed + recycledDelta;

        canFinalizeWithoutRevert = !paused();
        isFullyBackedPreFinalize = patientBal >= totalUnclaimedShares + recycledMatchingPool + pool;
        councilRefundPayableNow = patientBal > postPatientReq
            ? (councilRefundReq <= patientBal - postPatientReq ? councilRefundReq : patientBal - postPatientReq)
            : 0;
        councilRefundSubordinated = councilRefundReq - councilRefundPayableNow;
        uint256 postPatientBal = patientBal - councilRefundPayableNow;
        postFinalizePatientShortfall = postPatientReq > postPatientBal ? postPatientReq - postPatientBal : 0;
    }

    function requiredSolvencyBalance() public view returns (uint256) {
        uint256 required = totalUnclaimedShares + recycledMatchingPool;
        if (currentRound > 0 && rounds[currentRound].state == RoundState.Active) {
            required += rounds[currentRound].matchingPool;
        }
        return required;
    }

    function currentSolvencyShortfall() public view returns (uint256) {
        uint256 required = requiredSolvencyBalance();
        uint256 actual = _patientAvailableLiquidity();
        return required > actual ? required - actual : 0;
    }

    function totalObservedShortfall() external view returns (uint256) {
        return totalDebt;
    }

    function roundObservedShortfallIncrease(uint256 roundId) external view returns (uint256) {
        return roundDeficit[roundId];
    }

    function refreshSolvencyDebt() external whenNotPaused returns (uint256) {
        uint256 roundId = currentRound;
        if (roundId == 0) roundId = 1;
        return _syncCurrentSolvencyDebt(roundId);
    }

    function _previewFinalize(uint256 roundId)
        internal
        view
        returns (
            address[] memory projects,
            uint256[] memory expectedShares,
            uint256 actualBalance,
            uint256 totalRequiredAfterFinalize,
            bool isSufficient
        )
    {
        Round storage r = rounds[roundId];
        if (r.state != RoundState.Active) revert WrongRoundState();

        uint256 count = r.projectCount;
        projects = new address[](count);
        expectedShares = new uint256[](count);

        uint256 pool = r.matchingPool;
        (uint256 distributed, uint256 cappedSurplus) = _fillPreviewShares(
            roundId,
            count,
            pool,
            projects,
            expectedShares
        );

        uint256 recycledRefund = 0;
        if (pool > distributed + cappedSurplus) {
            uint256 dust = pool - distributed - cappedSurplus;
            uint256 councilRefund = (dust * r.freshMatchingPool) / pool;
            recycledRefund = dust - councilRefund;
        }

        actualBalance = _patientAvailableLiquidity();
        totalRequiredAfterFinalize = totalUnclaimedShares + recycledMatchingPool + distributed + cappedSurplus + recycledRefund;
        isSufficient = actualBalance >= totalUnclaimedShares + recycledMatchingPool + pool;
    }

    function _fillPreviewShares(
        uint256 roundId,
        uint256 count,
        uint256 pool,
        address[] memory projects,
        uint256[] memory expectedShares
    ) internal view returns (uint256 distributed, uint256 cappedSurplus) {
        uint256 totalWeight = _totalSquaredWeight(roundId, count);
        uint256 maxShare = (pool * projectMatchingCapBps) / MAX_BPS;
        for (uint256 i = 0; i < count; i++) {
            projects[i] = roundProjects[roundId][i].recipient;
            if (totalWeight == 0) continue;
            uint256 votes = roundProjects[roundId][i].voteCount;
            uint256 weight = votes * votes;
            (uint256 share, uint256 surplus) = _cappedMatchingShare(pool, weight, totalWeight, maxShare);
            cappedSurplus += surplus;
            expectedShares[i] = share;
            distributed += share;
        }
    }

    function _totalSquaredWeight(uint256 roundId, uint256 count) internal view returns (uint256 totalWeight) {
        for (uint256 i = 0; i < count; i++) {
            uint256 votes = roundProjects[roundId][i].voteCount;
            totalWeight += votes * votes;
        }
    }

    function _recordFinalizedShares(
        uint256 roundId,
        uint256 count,
        uint256 pool,
        uint256 totalWeight
    ) internal returns (uint256 distributed, uint256 cappedSurplus) {
        uint256 maxShare = (pool * projectMatchingCapBps) / MAX_BPS;
        for (uint256 i = 0; i < count; i++) {
            uint256 votes = roundProjects[roundId][i].voteCount;
            uint256 weight = votes * votes;
            (uint256 share, uint256 surplus) = _cappedMatchingShare(pool, weight, totalWeight, maxShare);
            cappedSurplus += surplus;
            if (share > 0) {
                roundProjectShares[roundId][i] = share;
                distributed += share;
            }
        }
    }

    function _cappedMatchingShare(
        uint256 pool,
        uint256 weight,
        uint256 totalWeight,
        uint256 maxShare
    ) internal pure returns (uint256 share, uint256 cappedSurplus) {
        if (weight == 0) return (0, 0);
        uint256 rawShare = (pool * weight) / totalWeight;
        if (rawShare > maxShare) {
            return (maxShare, rawShare - maxShare);
        }
        return (rawShare, 0);
    }

    function _syncCurrentSolvencyDebt(uint256 roundId) internal returns (uint256) {
        return _syncSolvencyDebtWithCause(roundId, requiredSolvencyBalance(), _patientAvailableLiquidity(), false);
    }

    function _syncSolvencyDebt(uint256 roundId, uint256 required, uint256 actual) internal returns (uint256) {
        return _syncSolvencyDebtWithCause(roundId, required, actual, false);
    }

    function _syncSolvencyDebtWithCause(
        uint256 roundId,
        uint256 required,
        uint256 actual,
        bool causalTopUp
    ) internal returns (uint256) {
        bool wasUnderbacked = totalDebt > 0;
        uint256 outstanding = required > actual ? required - actual : 0;
        if (outstanding > totalDebt) {
            uint256 queued = outstanding - totalDebt;
            totalDebt = outstanding;
            roundDeficit[roundId] += queued;
            emit DebtQueued(roundId, queued);
            emit ShortfallObserved(roundId, queued, outstanding);
        } else if (outstanding < totalDebt) {
            uint256 settled = totalDebt - outstanding;
            totalDebt = outstanding;
            emit DebtSettled(roundId, settled);
            emit ShortfallReduced(roundId, settled, outstanding, causalTopUp);
            if (wasUnderbacked && outstanding == 0) {
                lastFullSolvencyTimestamp = block.timestamp;
            }
        }
        return outstanding;
    }

    // =========================================================
    // EMERGENCY CONTROL
    // =========================================================

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(COUNCIL_ROLE) {
        _unpause();
    }

    // =========================================================
    // RECOVERY
    // =========================================================

    function sweep(address _token, uint256 _amount) external nonReentrant onlyRole(COUNCIL_ROLE) {
        if (_token == address(0)) revert InvalidAddress();
        if (_amount == 0) revert ZeroAmount();
        if (_token == address(token)) revert CannotSweepMatchingToken();
        IERC20(_token).safeTransfer(msg.sender, _amount);
        emit Sweep(_token, msg.sender, _amount);
    }
}
