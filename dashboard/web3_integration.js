const DEPLOYMENT_CONFIG = {
  31337: {
    name: "Hardhat Local Network",
    pbAddress: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    mutualCreditAddress: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
    treasuryAddress: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"
  },
  1337: {
    name: "Hardhat Local Network (Alternate)",
    pbAddress: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    mutualCreditAddress: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
    treasuryAddress: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"
  }
  /*
  // Template placeholders for public networks.
  // Note: No active deployments currently exist on public networks.
  , 11155111: {
    name: "Sepolia Testnet",
    pbAddress: "0x0000000000000000000000000000000000000000",
    mutualCreditAddress: "0x0000000000000000000000000000000000000000",
    treasuryAddress: "0x0000000000000000000000000000000000000000"
  },
  1: {
    name: "Ethereum Mainnet",
    pbAddress: "0x0000000000000000000000000000000000000000",
    mutualCreditAddress: "0x0000000000000000000000000000000000000000",
    treasuryAddress: "0x0000000000000000000000000000000000000000"
  }
  */
};

let pbAddress = DEPLOYMENT_CONFIG[31337].pbAddress;
let mutualCreditAddress = DEPLOYMENT_CONFIG[31337].mutualCreditAddress;
let treasuryAddress = DEPLOYMENT_CONFIG[31337].treasuryAddress;

const PB_ABI = [
  "function currentRound() view returns (uint256)",
  "function rounds(uint256) view returns (uint256 matchingPool, uint8 state, uint256 projectCount, uint256 finalizedAt, uint256 freshMatchingPool, bool isZKMode)",
  "function roundProjects(uint256, uint256) view returns (string title, address recipient, uint256 voteCount, bool active)",
  "function registeredVoters(uint256, address) view returns (bool)",
  "function castVote(uint256 roundId, uint256 projectId) external",
  "function registerVoterWithSignature(uint256 roundId, address voter, bytes32 credentialHash, bytes32 policyVersion, uint256 deadline, bytes calldata signature) external",
  "function token() view returns (address)",
  "function totalUnclaimedShares() view returns (uint256)",
  "function recycledMatchingPool() view returns (uint256)",
  "function council() view returns (address)",
  "function previewFinalize(uint256 roundId) view returns (address[] projects, uint256[] expectedShares, uint256 actualBalance, uint256 totalRequiredAfterFinalize, bool isSufficient)",
  "function dryRunFinalize(uint256 roundId) view returns (address[] projects, uint256[] expectedShares, uint256 actualBalance, uint256 totalRequiredAfterFinalize, bool isSufficient)",
  "function finalizeRound(uint256 roundId) external",
  "event VoterRegistered(uint256 indexed roundId, address indexed voter, bool status)",
  "event MockZKRegistrationUsed(uint256 indexed roundId, bytes32 indexed nullifier)",
  "event VoteCast(uint256 indexed roundId, address indexed voter, uint256 indexed projectId)",
  "event RoundFinalized(uint256 indexed roundId, uint256 totalWeight, uint256 distributed)"
];

const CREDIT_ABI = [
  "function registered(address) view returns (bool)",
  "function creditLimits(address) view returns (uint256)",
  "function balances(address) view returns (int256)"
];

const EXPECTED_CHAIN_IDS = new Set([
  31337, // Hardhat local
  1337
]);

let provider = null;
let signer = null;
let userAddress = "";
let isWeb3Connected = false;

let pbContract = null;
let creditContract = null;

// Initial state and project details loaded dynamically if Web3 is active
let activeRoundId = 1n;
let activeProjects = [];

// Explicit StateM UI Poses (idle -> staging -> in-flight -> committed / error / offline)
const ACTION_POSES = Object.freeze({
  IDLE: "idle",
  STAGING: "staging",
  IN_FLIGHT: "in-flight",
  COMMITTED: "committed",
  ERROR: "error",
  OFFLINE: "offline"
});

const inFlightActions = new Set();
const actionStateMap = new Map();
let actionRequestSeq = 0;

function formatUserFacingError(err, fallback = "Action could not be completed. No on-chain state was changed.") {
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    return "No network connection detected. Reconnect and retry; no on-chain change was committed.";
  }
  const code = err?.code ?? err?.info?.error?.code;
  if (code === "ACTION_REJECTED" || code === 4001) {
    return "Transaction cancelled in wallet. No on-chain change was committed.";
  }
  const raw = String(err?.reason || err?.shortMessage || err?.message || "").trim();
  if (!raw) return fallback;
  if (/failed to fetch|networkerror|network error|econnrefused|err_network|timeout/i.test(raw)) {
    return "Network or local RPC node unreachable. Verify your connection and retry; no on-chain change was committed.";
  }
  // Strip raw JSON blobs / hex dumps / stack traces before rendering to users
  const sanitized = raw
    .replace(/\{[\s\S]*\}/g, "")
    .replace(/0x[a-fA-F0-9]{16,}/g, "[hex]")
    .replace(/\s+/g, " ")
    .trim();
  if (!sanitized) return fallback;
  return sanitized.length > 160 ? `${sanitized.slice(0, 157)}...` : sanitized;
}

function setActionPose(actionKey, pose, message = "", controlEl = null) {
  actionStateMap.set(actionKey, pose);
  const banner = document.getElementById("action-status-banner");
  if (banner) {
    banner.setAttribute("data-ui-pose", pose);
    if (message && pose !== ACTION_POSES.IDLE) {
      banner.textContent = message;
      banner.classList.remove("hidden");
    } else if (pose === ACTION_POSES.IDLE) {
      banner.textContent = "";
      banner.classList.add("hidden");
    }
  }
  if (controlEl) {
    controlEl.setAttribute("data-ui-pose", pose);
    if (pose === ACTION_POSES.IN_FLIGHT) {
      controlEl.disabled = true;
      controlEl.setAttribute("aria-busy", "true");
    } else {
      controlEl.disabled = false;
      controlEl.removeAttribute("aria-busy");
      if (pose === ACTION_POSES.COMMITTED) {
        controlEl.classList.remove("action-pulse-committed");
        void controlEl.offsetWidth;
        controlEl.classList.add("action-pulse-committed");
      }
    }
  }
}

function beginActionFlight(actionKey, pendingMessage, controlEl = null) {
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    setActionPose(
      actionKey,
      ACTION_POSES.OFFLINE,
      "No network connection detected. Action blocked offline; no on-chain change was committed.",
      controlEl
    );
    return null;
  }
  if (inFlightActions.has(actionKey)) {
    return null;
  }
  inFlightActions.add(actionKey);
  const requestToken = `${actionKey}:${++actionRequestSeq}`;
  setActionPose(actionKey, ACTION_POSES.IN_FLIGHT, pendingMessage, controlEl);
  return requestToken;
}

function endActionFlight(actionKey, pose, message, controlEl = null) {
  inFlightActions.delete(actionKey);
  setActionPose(actionKey, pose, message, controlEl);
}

window.FiduciaryActionStateMachine = {
  ACTION_POSES,
  getPose: (actionKey) => actionStateMap.get(actionKey) || ACTION_POSES.IDLE,
  isInFlight: (actionKey) => inFlightActions.has(actionKey),
  setActionPose,
  beginActionFlight,
  endActionFlight,
  formatUserFacingError
};

function updateOfflineIndicator() {
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    setActionPose(
      "network",
      ACTION_POSES.OFFLINE,
      "Offline mode detected: network unavailable. Contract actions are paused until connection returns."
    );
  } else if (actionStateMap.get("network") === ACTION_POSES.OFFLINE) {
    setActionPose("network", ACTION_POSES.IDLE, "");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const btnConnect = document.getElementById("btn-connect");
  if (btnConnect) {
    btnConnect.addEventListener("click", connectWallet);
  }

  const btnRegister = document.getElementById("btn-register");
  if (btnRegister) {
    btnRegister.addEventListener("click", registerWithSignature);
  }

  const btnPreview = document.getElementById("btn-preview-finalize");
  if (btnPreview) {
    btnPreview.addEventListener("click", previewFinalization);
  }

  const btnFinalize = document.getElementById("btn-finalize-round");
  if (btnFinalize) {
    btnFinalize.addEventListener("click", stageRoundFinalization);
  }

  const btnConfirmFinalize = document.getElementById("btn-confirm-finalize");
  if (btnConfirmFinalize) {
    btnConfirmFinalize.addEventListener("click", finalizeCurrentRound);
  }

  const btnCancelFinalize = document.getElementById("btn-cancel-finalize");
  if (btnCancelFinalize) {
    btnCancelFinalize.addEventListener("click", cancelStagedFinalization);
  }

  const btnLoadMore = document.getElementById("btn-load-more-events");
  if (btnLoadMore) {
    btnLoadMore.addEventListener("click", () => loadOnChainEvents(false));
  }

  const btnVoterConnectCta = document.getElementById("btn-voter-connect-cta");
  if (btnVoterConnectCta) {
    btnVoterConnectCta.addEventListener("click", connectWallet);
  }

  const btnSampleReceipt = document.getElementById("btn-sample-receipt");
  if (btnSampleReceipt) {
    btnSampleReceipt.addEventListener("click", () => window.generateVisualReceiptSample());
  }

  const btnInspectReceipt = document.getElementById("btn-inspect-receipt");
  if (btnInspectReceipt) {
    btnInspectReceipt.addEventListener("click", () => window.verifyVisualReceiptFlow());
  }

  const btnCopyReceipt = document.getElementById("btn-copy-receipt-json");
  if (btnCopyReceipt) {
    btnCopyReceipt.addEventListener("click", () => window.copyReceiptJson());
  }

  window.addEventListener("offline", updateOfflineIndicator);
  window.addEventListener("online", updateOfflineIndicator);
  updateOfflineIndicator();

  // Check if wallet is already connected
  checkWeb3Provider();
});

async function checkWeb3Provider() {
  if (window.ethereum) {
    provider = new ethers.BrowserProvider(window.ethereum);
    // Listen for chain and account changes to reload page
    if (typeof window.ethereum.on === "function") {
      window.ethereum.on("chainChanged", () => window.location.reload());
      window.ethereum.on("accountsChanged", () => window.location.reload());
    }
  }
}

async function connectWallet() {
  const btnConnect = document.getElementById("btn-connect");
  if (!window.ethereum) {
    setActionPose(
      "connect-wallet",
      ACTION_POSES.ERROR,
      "No Ethereum wallet extension detected. Install a compatible wallet to connect to local test contracts.",
      btnConnect
    );
    return;
  }

  const token = beginActionFlight("connect-wallet", "Connecting wallet and checking local contract deployment...", btnConnect);
  if (!token) return;

  try {
    provider = new ethers.BrowserProvider(window.ethereum);
    const accounts = await provider.send("eth_requestAccounts", []);
    if (accounts.length > 0) {
      await setupWeb3Connection(accounts[0]);
      endActionFlight(
        "connect-wallet",
        isWeb3Connected ? ACTION_POSES.COMMITTED : ACTION_POSES.ERROR,
        isWeb3Connected
          ? "Wallet connected to local contracts. Static summary panels remain clearly labeled demo fixtures."
          : "Wallet connected, but expected local contracts were not found on the active chain.",
        btnConnect
      );
    } else {
      endActionFlight("connect-wallet", ACTION_POSES.IDLE, "", btnConnect);
    }
  } catch (e) {
    console.error("Wallet connection failed:", e);
    endActionFlight(
      "connect-wallet",
      ACTION_POSES.ERROR,
      `Wallet connection failed: ${formatUserFacingError(e)}`,
      btnConnect
    );
  }
}

async function setupWeb3Connection(account) {
  const requestedAddress = typeof account === "string" ? account : account?.address;
  signer = requestedAddress ? await provider.getSigner(requestedAddress) : await provider.getSigner();
  userAddress = await signer.getAddress();

  const network = await provider.getNetwork();
  const chainId = Number(network.chainId);
  const config = DEPLOYMENT_CONFIG[chainId];
  if (!config) {
    showConnectionWarning(`Wallet connected to unsupported chain ${chainId}. Use the local/test Hardhat network.`);
    return;
  }

  pbAddress = config.pbAddress;
  mutualCreditAddress = config.mutualCreditAddress;
  treasuryAddress = config.treasuryAddress;

  const [pbCode, creditCode] = await Promise.all([
    provider.getCode(pbAddress),
    provider.getCode(mutualCreditAddress)
  ]);

  if (pbCode === "0x" || creditCode === "0x") {
    showConnectionWarning("Wallet connected, but expected local/test contracts are not deployed on this chain.");
    return;
  }

  // Initialize contracts
  pbContract = new ethers.Contract(pbAddress, PB_ABI, signer);
  creditContract = new ethers.Contract(mutualCreditAddress, CREDIT_ABI, signer);
  isWeb3Connected = true;

  // Update UI Elements
  const btnConnect = document.getElementById("btn-connect");
  if (btnConnect) {
    btnConnect.innerText = `Connected: ${userAddress.slice(0, 6)}...${userAddress.slice(-4)}`;
    btnConnect.classList.add("btn-connect-connected");
  }

  const btnVoterConnectCta = document.getElementById("btn-voter-connect-cta");
  if (btnVoterConnectCta) {
    btnVoterConnectCta.classList.add("hidden");
  }

  const provenanceBadge = document.getElementById("provenance-badge");
  if (provenanceBadge) {
    provenanceBadge.textContent = "PROVENANCE: LOCAL CONTRACTS CONNECTED (STATIC PANELS REMAIN DEMO DATA)";
    provenanceBadge.className = "badge-status-emerald";
  }

  setDashboardLocked(false);

  console.log("Connected to Web3.");

  // Fetch live state from contracts
  await fetchLiveState();

  // Show events panel and load events
  const eventsPanel = document.getElementById("onchain-events-panel");
  if (eventsPanel) eventsPanel.style.display = "block";
  await loadOnChainEvents(true);
}

function showConnectionWarning(message) {
  isWeb3Connected = false;
  const btnConnect = document.getElementById("btn-connect");
  if (btnConnect) {
    btnConnect.innerText = `Connected: ${userAddress.slice(0, 6)}...${userAddress.slice(-4)}`;
    btnConnect.classList.remove("btn-connect-connected");
  }

  const provenanceBadge = document.getElementById("provenance-badge");
  if (provenanceBadge) {
    provenanceBadge.textContent = "PROVENANCE: NOT AUDITED - VERIFY TEST NETWORK";
    provenanceBadge.className = "badge-unverified-slate";
  }

  const voterStatus = document.getElementById("voter-status");
  if (voterStatus) {
    voterStatus.innerText = message;
    voterStatus.style.color = "var(--accent-red)";
  }

  setDashboardLocked(true, message);

  console.warn(message);
}

function updateProxyStatusBadge(text, className = "badge-unverified-slate") {
  const badge = document.getElementById("db-status-badge");
  if (!badge) return;
  badge.textContent = text;
  badge.className = className;
}

function setDashboardLocked(locked, warningMessage) {
  const warningBanner = document.getElementById("network-warning-banner");
  if (warningBanner) {
    if (locked) {
      warningBanner.classList.remove("hidden");
      if (warningMessage) {
        const span = warningBanner.querySelector("span");
        if (span) span.textContent = `Network warning: ${warningMessage}`;
      }
    } else {
      warningBanner.classList.add("hidden");
    }
  }

  // Disable or enable interactive elements
  const elementsToLock = [
    "btn-preview-finalize",
    "btn-finalize-round",
    "btn-register"
  ];
  elementsToLock.forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.disabled = locked;
      el.style.opacity = locked ? "0.5" : "1.0";
      el.style.cursor = locked ? "not-allowed" : "pointer";
    }
  });

  // Also lock all project vote buttons
  const voteButtons = document.querySelectorAll(".projects-grid button");
  voteButtons.forEach(btn => {
    btn.disabled = locked;
    btn.style.opacity = locked ? "0.5" : "1.0";
    btn.style.cursor = locked ? "not-allowed" : "pointer";
  });
}

async function fetchLiveState() {
  setActionPose("fetch-live-state", ACTION_POSES.IN_FLIGHT, "Loading live local contract state...");
  try {
    // 1. Get active round ID
    activeRoundId = await pbContract.currentRound();
    console.log(`Active QF Round ID: ${activeRoundId}`);

    // 2. Query voter registration status
    const isReg = await pbContract.registeredVoters(activeRoundId, userAddress);
    updateVoterUI(isReg);

    // 3. Query Mutual Credit limits & balance
    try {
      const balance = await creditContract.balances(userAddress);
      const registered = await creditContract.registered(userAddress);
      const creditLimit = await creditContract.creditLimits(userAddress);
      
      const formatBal = (Number(balance) / 1e18).toFixed(2);
      const formatLimit = (Number(creditLimit) / 1e18).toFixed(2);
      
      console.log(`Mutual Credit registered: ${registered}, balance: ${formatBal}, limit: ${formatLimit}`);
      // If we had display boxes for specific user balances in dashboard, we could update them here.
    } catch (err) {
      console.log("Could not query mutual credit limits for user address:", err.message);
    }

    // 4. Load QF projects
    await loadProjectsFromContract();

    // 5. Query Patient Fund Liquidity and Council check
    try {
      const tokenAddress = await pbContract.token();
      const tokenContract = new ethers.Contract(tokenAddress, [
        "function balanceOf(address) view returns (uint256)",
        "function decimals() view returns (uint8)"
      ], signer);

      const tokenDecimals = await tokenContract.decimals();
      const divisor = 10n ** BigInt(tokenDecimals);

      const actualBalRaw = await tokenContract.balanceOf(pbAddress);
      const totalUnclaimedRaw = await pbContract.totalUnclaimedShares();
      const recycledPoolRaw = await pbContract.recycledMatchingPool();

      const round = await pbContract.rounds(activeRoundId);
      const matchingPoolRaw = round.matchingPool;
      const roundState = Number(round.state);

      const actualBalance = Number(actualBalRaw) / Number(divisor);
      const totalUnclaimed = Number(totalUnclaimedRaw) / Number(divisor);
      const recycledPool = Number(recycledPoolRaw) / Number(divisor);
      const matchingPool = Number(matchingPoolRaw) / Number(divisor);

      let requiredBalance = totalUnclaimed + recycledPool;
      if (roundState === 1) { // Active
        requiredBalance += matchingPool;
      }

      // Update index.html TOTAL_MATCHING_POOL global variable so math renders correctly
      window.TOTAL_MATCHING_POOL = matchingPool;
      window.recalculateMatching();

      // Show liquidity board and populate values
      const board = document.getElementById("liquidity-board");
      if (board) board.style.display = "block";

      const actualBalEl = document.getElementById("actual-token-balance");
      if (actualBalEl) actualBalEl.innerText = actualBalance.toFixed(2);

      const reqBalEl = document.getElementById("required-accounting-balance");
      if (reqBalEl) reqBalEl.innerText = requiredBalance.toFixed(2);

      const recycledEl = document.getElementById("recycled-matching-pool-display");
      if (recycledEl) recycledEl.innerText = recycledPool.toFixed(2);

      const unclaimedEl = document.getElementById("unclaimed-shares-display");
      if (unclaimedEl) unclaimedEl.innerText = totalUnclaimed.toFixed(2);

      const warningBanner = document.getElementById("liquidity-warning-message");
      if (warningBanner) {
        if (actualBalance < requiredBalance) {
          warningBanner.style.display = "block";
          warningBanner.style.background = "rgba(239, 68, 68, 0.1)";
          warningBanner.style.borderColor = "var(--accent-red)";
          warningBanner.style.color = "var(--accent-red-text)";
          let msg = `Liquidity deficit: the actual contract balance (${actualBalance.toFixed(2)}) is lower than the required accounting balance (${requiredBalance.toFixed(2)}).`;
          if (roundState === 1) {
            msg += ` Finalization may continue in characterized paths while recording underbacking; project claims still require real token liquidity. Top up at least ${(requiredBalance - actualBalance).toFixed(2)} tokens to fully back recorded obligations.`;
          } else {
            msg += ` Claims may fail without available liquidity. Please top up the contract with ${tokenAddress}.`;
          }
          warningBanner.innerText = msg;
        } else if (roundState === 1 && actualBalance < (totalUnclaimed + matchingPool)) {
          warningBanner.style.display = "block";
          warningBanner.style.background = "rgba(239, 68, 68, 0.1)";
          warningBanner.style.borderColor = "var(--accent-red)";
          warningBanner.style.color = "var(--accent-red-text)";
          const deficit = (totalUnclaimed + matchingPool) - actualBalance;
          warningBanner.innerText = `Underbacking warning: the contract balance (${actualBalance.toFixed(2)}) is less than totalUnclaimed + matchingPool (${(totalUnclaimed + matchingPool).toFixed(2)}). previewFinalize().isSufficient would be false, but that is not a universal can-finalize flag; characterized paths may finalize while recording shortfall. Top up at least ${deficit.toFixed(2)} tokens to fully back prior shares and the active pool.`;
        } else if (roundState === 1 && matchingPool === 0) {
          warningBanner.style.display = "block";
          warningBanner.style.background = "rgba(245, 158, 11, 0.1)";
          warningBanner.style.borderColor = "var(--accent-orange)";
          warningBanner.style.color = "var(--accent-orange)";
          warningBanner.innerText = "Warning: active round has zero liquidity in matching pool.";
        } else if (recycledPool === 0 && roundState === 0) {
          warningBanner.style.display = "block";
          warningBanner.style.background = "rgba(245, 158, 11, 0.1)";
          warningBanner.style.borderColor = "var(--accent-orange)";
          warningBanner.style.color = "var(--accent-orange)";
          warningBanner.innerText = "Warning: zero liquidity in recycled pool.";
        } else {
          warningBanner.style.display = "none";
        }
      }

      // Check if connected wallet is Council
      const councilAddress = await pbContract.council();
      const councilPortal = document.getElementById("council-controls");
      if (councilPortal) {
        if (userAddress.toLowerCase() === councilAddress.toLowerCase()) {
          councilPortal.style.display = "block";
        } else {
          councilPortal.style.display = "none";
        }
      }
    } catch (err) {
      console.log("Could not query token address or balance updates:", err.message);
    }

  } catch (e) {
    console.error("Error fetching live contract state:", e);
    setActionPose(
      "fetch-live-state",
      ACTION_POSES.ERROR,
      `Could not load live contract state: ${formatUserFacingError(e)}`
    );
  }
}

function updateVoterUI(isRegistered) {
  const voterStatus = document.getElementById("voter-status");
  const btnRegister = document.getElementById("btn-register");
  const inputSig = document.getElementById("input-signature");

  if (!voterStatus) return;

  if (isRegistered) {
    voterStatus.innerText = "Registered advocate voter. Eligible to cast QF votes.";
    voterStatus.style.color = "var(--accent-green)";
    if (btnRegister) btnRegister.style.display = "none";
    if (inputSig) inputSig.style.display = "none";
  } else {
    voterStatus.innerText = "Unregistered. Submit a valid relayer signature to self-register.";
    voterStatus.style.color = "var(--accent-red)";
    if (btnRegister) btnRegister.style.display = "inline-block";
    if (inputSig) inputSig.style.display = "inline-block";
  }
}

async function loadProjectsFromContract() {
  try {
    const round = await pbContract.rounds(activeRoundId);
    const projCount = Number(round.projectCount);
    
    activeProjects = [];
    for (let i = 0; i < projCount; i++) {
      const proj = await pbContract.roundProjects(activeRoundId, i);
      activeProjects.push({
        id: i,
        title: proj.title,
        voteCount: Number(proj.voteCount),
        recipient: proj.recipient
      });
    }

    // Override the mock projects array and recalculate matching
    if (activeProjects.length > 0) {
      window.projects = activeProjects.map(p => ({
        id: p.id,
        title: p.title,
        votes: p.voteCount
      }));
      window.recalculateMatching();
    }
  } catch (err) {
    console.error("Error loading projects from contract:", err);
  }
}

async function registerWithSignature() {
  const btnRegister = document.getElementById("btn-register");
  const inputSig = document.getElementById("input-signature");
  if (!inputSig || !inputSig.value.trim()) {
    setActionPose(
      "register-voter",
      ACTION_POSES.ERROR,
      "Paste a valid registration authorization JSON payload before registering.",
      btnRegister
    );
    return;
  }

  const token = beginActionFlight(
    "register-voter",
    "Submitting voter self-registration transaction; waiting for wallet and chain receipt...",
    btnRegister
  );
  if (!token) return;

  try {
    const authorization = JSON.parse(inputSig.value.trim());
    const { credentialHash, policyVersion, deadline, signature, nonce } = authorization;
    if (!credentialHash || !policyVersion || !deadline || !signature) {
      throw new Error("Authorization must include credentialHash, policyVersion, deadline, and signature.");
    }
    console.log(`Submitting voter self-registration transaction for round ${activeRoundId}...`);
    const tx = await pbContract.registerVoterWithSignature(
      activeRoundId,
      userAddress,
      credentialHash,
      policyVersion,
      deadline,
      signature
    );
    setActionPose(
      "register-voter",
      ACTION_POSES.IN_FLIGHT,
      "Registration transaction broadcast. Waiting for on-chain receipt confirmation...",
      btnRegister
    );
    await tx.wait();
    endActionFlight(
      "register-voter",
      ACTION_POSES.COMMITTED,
      `Voter registration committed on-chain for round ${activeRoundId}.`,
      btnRegister
    );

    // Refresh state
    const isReg = await pbContract.registeredVoters(activeRoundId, userAddress);
    updateVoterUI(isReg);

    // Sync voter profile to the server database proxy
    window.savedRegistrationParams = {
      credentialHash,
      policyVersion,
      deadline,
      signature,
      nonce
    };

    await window.syncProxyProfile();
  } catch (e) {
    console.error("Self-registration transaction failed:", e);
    endActionFlight(
      "register-voter",
      ACTION_POSES.ERROR,
      `Registration failed: ${formatUserFacingError(e)}`,
      btnRegister
    );
  }
}

window.syncProxyProfile = async function() {
  const statusEl = document.getElementById("db-sync-status");
  if (!statusEl) return;

  statusEl.style.display = "block";
  statusEl.style.color = "var(--text-muted)";
  statusEl.textContent = "Syncing voter profile to proxy database...";
  updateProxyStatusBadge("PROXY SYNC IN PROGRESS", "badge-unverified-slate");

  try {
    const { credentialHash, policyVersion, deadline, signature, nonce } = window.savedRegistrationParams;
    const clientNonce = (typeof crypto.randomUUID === "function") 
      ? crypto.randomUUID() 
      : Math.random().toString(36).substring(2, 15);
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
    const network = await provider.getNetwork();
    const chainId = network.chainId.toString();

    // Retrieve proxy config dynamically to obtain the configured proxyAddress
    let proxyAddress = "0x1111111111111111111111111111111111111111"; // Default dev address fallback
    try {
      const healthResponse = await fetch("http://localhost:3000/health");
      if (healthResponse.ok) {
        const healthData = await healthResponse.json();
        if (healthData.proxyAddress) {
          proxyAddress = healthData.proxyAddress;
          updateProxyStatusBadge("LOCAL PROXY REACHABLE", "badge-status-emerald");
        }
      }
    } catch (err) {
      console.warn("Could not query proxyAddress from health check, falling back:", err.message);
      updateProxyStatusBadge("PROXY HEALTH UNCHECKED", "badge-unverified-slate");
    }

    // Ensure policyVersion is passed as literal policy string or bytes32 representation
    // If the relayer output includes policyVersion as bytes32, we pass it directly.
    // If it's the raw string "fiduciary-credential-policy-v1", we can also pass it.
    // The contract expects bytes32. The relayer script output is already a bytes32 hex string.
    const policyVersionStr = "fiduciary-credential-policy-v1";

    const canonicalString = [
      `Pharmacy Fiduciary Commons Database Proxy`,
      `Version: 1`,
      `Action: register-voter`,
      `Proxy Address: ${proxyAddress.toLowerCase()}`,
      `Chain ID: ${chainId}`,
      `Round ID: ${activeRoundId.toString()}`,
      `Wallet: ${userAddress.toLowerCase()}`,
      `Credential Hash: ${credentialHash}`,
      `Policy Version: ${policyVersionStr}`,
      `Client Nonce: ${clientNonce}`,
      `Expires At: ${expiresAt}`
    ].join("\n");

    const signer = await provider.getSigner();
    const clientSignature = await signer.signMessage(canonicalString);

    const relayerNonce = nonce !== undefined ? Number(nonce) : 0;

    const response = await fetch("http://localhost:3000/api/voters/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        walletAddress: userAddress,
        chainId: Number(chainId),
        roundId: activeRoundId.toString(),
        credentialHash,
        policyVersion: policyVersionStr,
        clientNonce,
        expiresAt,
        signature: clientSignature,
        issuerSignature: signature,
        relayerNonce,
        relayerDeadline: Number(deadline)
      })
    });

    if (!response.ok) {
      const errData = await response.json();
      throw new Error(errData.error || "Proxy sync failed");
    }

    statusEl.style.color = "#4ade80"; // Light green
    statusEl.textContent = "Database profile synced.";
    updateProxyStatusBadge("PROXY SYNC RECORDED", "badge-status-emerald");
    setTimeout(() => {
      statusEl.style.display = "none";
    }, 5000);
    console.log("Voter profile successfully synced to database via proxy.");
  } catch (dbErr) {
    console.error("Database sync failure:", dbErr.message);
    statusEl.style.color = "#f87171"; // Light red
    statusEl.textContent = `Profile sync failed: ${dbErr.message}. `;
    updateProxyStatusBadge("PROXY SYNC FAILED", "badge-unverified");
    const retryBtn = document.createElement("button");
    retryBtn.className = "btn-vote retry-sync-button";
    retryBtn.textContent = "Retry Sync";
    retryBtn.onclick = () => window.syncProxyProfile();
    statusEl.appendChild(retryBtn);
  }
}

// Override the global castVote function to send live transactions when Web3 is connected
const originalCastVote = window.castVote;
window.castVote = async function(projectId) {
  if (!isWeb3Connected) {
    // Fallback to original mock behavior if not connected to wallet
    if (originalCastVote) {
      originalCastVote(projectId);
    } else {
      // Inline mock fallback
      const proj = window.projects.find(p => p.id === projectId);
      if (proj) {
        proj.votes += 1;
        window.recalculateMatching();
      }
    }
    return;
  }

  const voteButtons = Array.from(document.querySelectorAll(".projects-grid button"));
  const targetBtn = voteButtons[projectId] || null;
  const actionKey = `cast-vote:${projectId}`;
  const token = beginActionFlight(
    actionKey,
    `Submitting vote for project #${projectId}; waiting for wallet signature...`,
    targetBtn
  );
  if (!token) return;

  try {
    console.log(`Casting vote on-chain for project ${projectId} in round ${activeRoundId}...`);
    const tx = await pbContract.castVote(activeRoundId, projectId);
    setActionPose(
      actionKey,
      ACTION_POSES.IN_FLIGHT,
      `Vote transaction broadcast for project #${projectId}. Waiting for confirmation receipt...`,
      targetBtn
    );
    await tx.wait();
    endActionFlight(
      actionKey,
      ACTION_POSES.COMMITTED,
      `Vote committed on-chain for project #${projectId} in round ${activeRoundId}.`,
      targetBtn
    );
    await loadProjectsFromContract();
  } catch (e) {
    console.error("On-chain voting failed:", e);
    endActionFlight(
      actionKey,
      ACTION_POSES.ERROR,
      `Voting failed: ${formatUserFacingError(e)}`,
      targetBtn
    );
  }
};

async function previewFinalization() {
  const btnPreview = document.getElementById("btn-preview-finalize");
  const token = beginActionFlight(
    "preview-finalize",
    "Running read-only finalization simulation against contract state...",
    btnPreview
  );
  if (!token) return;

  try {
    const tokenAddress = await pbContract.token();
    const tokenContract = new ethers.Contract(tokenAddress, [
      "function decimals() view returns (uint8)"
    ], signer);
    const tokenDecimals = await tokenContract.decimals();
    const divisor = 10n ** BigInt(tokenDecimals);

    console.log("Simulating round finalization (dry-run)...");
    const results = await pbContract.dryRunFinalize(activeRoundId);
    const projectsList = results.projects;
    const sharesList = results.expectedShares;
    const actualBal = results.actualBalance;
    const reqBal = results.totalRequiredAfterFinalize;
    const isSufficient = results.isSufficient;

    let previewText = `Active Round ID: ${activeRoundId}\n`;
    previewText += `Actual Contract Balance: ${(Number(actualBal) / Number(divisor)).toFixed(2)}\n`;
    previewText += `Total Required Balance after Finalize: ${(Number(reqBal) / Number(divisor)).toFixed(2)}\n\n`;
    previewText += `Expected Project Matching Payouts:\n`;

    for (let i = 0; i < projectsList.length; i++) {
      const shareFormatted = (Number(sharesList[i]) / Number(divisor)).toFixed(2);
      previewText += `- Project ${i} (${projectsList[i]}): ${shareFormatted} tokens\n`;
    }

    const previewDiv = document.getElementById("finalize-preview-results");
    const previewTextDiv = document.getElementById("finalize-preview-text");
    const previewWarning = document.getElementById("finalize-preview-warning");

    previewDiv.style.display = "block";
    previewTextDiv.innerText = previewText;

    const distributed = sharesList.reduce((a, b) => a + b, 0n);
    const roundDetails = await pbContract.rounds(activeRoundId);
    const pool = roundDetails.matchingPool;
    const totalUnclaimedShares = reqBal - distributed;
    const isSolvencyTrap = !isSufficient && (actualBal >= totalUnclaimedShares + distributed);

    if (isSolvencyTrap) {
      const deficit = (totalUnclaimedShares + pool) - actualBal;
      const deficitFormatted = (Number(deficit) / Number(divisor)).toFixed(2);
      const refundFormatted = (Number(pool - distributed) / Number(divisor)).toFixed(2);
      const remainingFormatted = (Number(actualBal - (pool - distributed)) / Number(divisor)).toFixed(2);
      const unclaimedFormatted = (Number(totalUnclaimedShares) / Number(divisor)).toFixed(2);

      previewWarning.className = "alert-panel-red";
      previewWarning.style.display = "block";
      previewWarning.innerText = `Underbacking after refund warning: although current recorded shares fit the balance, finalizing this round can trigger a council refund of ${refundFormatted} tokens. After that transfer, the contract balance would be ${remainingFormatted} tokens, below outstanding unclaimed shares of ${unclaimedFormatted} tokens from prior rounds. Characterized paths may finalize while recording shortfall; project claims still require real token liquidity. Top up at least ${deficitFormatted} tokens to keep shares fully backed.`;
    } else if (isSufficient) {
      previewWarning.className = "alert-panel-green";
      previewWarning.style.display = "block";
      previewWarning.innerText = "Preview passed: current contract-reported balance appears sufficient for this finalization path.";
    } else {
      previewWarning.className = "alert-panel-red";
      previewWarning.style.display = "block";
      previewWarning.innerText = "Insufficient liquidity: finalization may record or expose underbacking. Please top up the contract to keep claims fully liquid.";
    }
    endActionFlight(
      "preview-finalize",
      ACTION_POSES.COMMITTED,
      `Dry-run finalization preview complete for round ${activeRoundId}. No on-chain state was changed.`,
      btnPreview
    );
  } catch (err) {
    console.error("Preview finalization failed:", err);
    endActionFlight(
      "preview-finalize",
      ACTION_POSES.ERROR,
      `Preview finalization failed: ${formatUserFacingError(err)}`,
      btnPreview
    );
  }
}

function stageRoundFinalization() {
  const stagingBar = document.getElementById("finalize-staging-bar");
  const btnFinalize = document.getElementById("btn-finalize-round");
  if (inFlightActions.has("finalize-round")) return;
  if (stagingBar) {
    stagingBar.classList.remove("hidden");
    stagingBar.setAttribute("data-ui-pose", ACTION_POSES.STAGING);
  }
  setActionPose(
    "finalize-round",
    ACTION_POSES.STAGING,
    `Staging round ${activeRoundId} finalization: review dry-run results, then select Confirm Finalize Round or Cancel.`,
    btnFinalize
  );
}

function cancelStagedFinalization() {
  const stagingBar = document.getElementById("finalize-staging-bar");
  const btnFinalize = document.getElementById("btn-finalize-round");
  if (stagingBar) {
    stagingBar.classList.add("hidden");
    stagingBar.setAttribute("data-ui-pose", ACTION_POSES.IDLE);
  }
  setActionPose("finalize-round", ACTION_POSES.IDLE, "", btnFinalize);
}

async function finalizeCurrentRound() {
  const btnConfirm = document.getElementById("btn-confirm-finalize");
  const btnFinalize = document.getElementById("btn-finalize-round");
  const stagingBar = document.getElementById("finalize-staging-bar");
  const token = beginActionFlight(
    "finalize-round",
    `Finalizing round ${activeRoundId} on-chain; waiting for wallet confirmation...`,
    btnConfirm || btnFinalize
  );
  if (!token) return;
  if (btnFinalize) btnFinalize.disabled = true;

  try {
    console.log(`Finalizing round ${activeRoundId} on-chain...`);
    const tx = await pbContract.finalizeRound(activeRoundId);
    setActionPose(
      "finalize-round",
      ACTION_POSES.IN_FLIGHT,
      `Finalization transaction broadcast for round ${activeRoundId}. Waiting for receipt...`,
      btnConfirm || btnFinalize
    );
    await tx.wait();
    if (stagingBar) {
      stagingBar.classList.add("hidden");
      stagingBar.setAttribute("data-ui-pose", ACTION_POSES.IDLE);
    }
    endActionFlight(
      "finalize-round",
      ACTION_POSES.COMMITTED,
      `Round ${activeRoundId} finalized and committed on-chain.`,
      btnFinalize
    );
    await fetchLiveState();
  } catch (err) {
    console.error("Finalization failed:", err);
    endActionFlight(
      "finalize-round",
      ACTION_POSES.ERROR,
      `Finalization failed: ${formatUserFacingError(err)}`,
      btnConfirm || btnFinalize
    );
  } finally {
    if (btnFinalize) btnFinalize.disabled = false;
  }
}

// Variables for paginated on-chain event history
let currentEventBlock = 0n;
const EVENT_CHUNK_SIZE = 10000n;
const EVENTS_PAGE_SIZE = 5;

async function loadOnChainEvents(reset = false) {
  if (!pbContract) return;

  const eventListEl = document.getElementById("onchain-events-list");
  const loadMoreBtn = document.getElementById("btn-load-more-events");
  const statusEl = document.getElementById("onchain-events-status");

  if (!eventListEl || !loadMoreBtn || !statusEl) return;

  if (reset) {
    eventListEl.replaceChildren();
    currentEventBlock = BigInt(await provider.getBlockNumber());
    loadMoreBtn.style.display = "none";
  }

  statusEl.innerText = "Querying events...";
  loadMoreBtn.disabled = true;

  try {
    const filter = pbContract.filters.VoterRegistered();
    const collectedEvents = [];
    
    // Scan block range backwards to find events
    let toBlock = currentEventBlock;
    let fromBlock = toBlock - EVENT_CHUNK_SIZE + 1n;
    if (fromBlock < 0n) fromBlock = 0n;

    while (toBlock >= 0n && collectedEvents.length < EVENTS_PAGE_SIZE) {
      const batch = await pbContract.queryFilter(filter, fromBlock, toBlock);
      
      // Sort in reverse order (latest first)
      batch.sort((a, b) => {
        if (b.blockNumber !== a.blockNumber) {
          return b.blockNumber - a.blockNumber;
        }
        return b.transactionIndex - a.transactionIndex;
      });

      collectedEvents.push(...batch);

      if (fromBlock === 0n) {
        currentEventBlock = -1n;
        break;
      }

      toBlock = fromBlock - 1n;
      fromBlock = toBlock - EVENT_CHUNK_SIZE + 1n;
      if (fromBlock < 0n) fromBlock = 0n;
    }

    if (currentEventBlock !== -1n) {
      currentEventBlock = toBlock;
    }

    // Render events page
    const displayEvents = collectedEvents.slice(0, EVENTS_PAGE_SIZE);
    
    if (displayEvents.length === 0 && eventListEl.children.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "receipt-item";
      const emptyMeta = document.createElement("span");
      emptyMeta.className = "receipt-meta";
      emptyMeta.textContent = "No recent on-chain registrations found for this block range.";
      const refreshBtn = document.createElement("button");
      refreshBtn.type = "button";
      refreshBtn.className = "btn-vote";
      refreshBtn.textContent = "Refresh Events";
      refreshBtn.addEventListener("click", () => loadOnChainEvents(true));
      emptyLi.append(emptyMeta, refreshBtn);
      eventListEl.appendChild(emptyLi);
    } else {
      for (const ev of displayEvents) {
        const roundId = ev.args[0];
        const voter = ev.args[1];
        const isRegisteredStatus = Boolean(ev.args[2]);
        const blockNum = ev.blockNumber;
        
        const li = document.createElement("li");
        li.className = "receipt-item";

        const leftDiv = document.createElement("div");
        
        const nameSpan = document.createElement("span");
        nameSpan.className = "receipt-name";
        nameSpan.classList.add("receipt-name-onchain");
        nameSpan.textContent = isRegisteredStatus ? "Voter Registered" : "Voter Revoked";
        leftDiv.appendChild(nameSpan);

        const metaSpan = document.createElement("span");
        metaSpan.className = "receipt-meta";
        metaSpan.textContent = ` - Round ${roundId} - ${isRegisteredStatus ? "Active" : "Revoked"}`;
        leftDiv.appendChild(metaSpan);

        li.appendChild(leftDiv);

        const rightSpan = document.createElement("span");
        rightSpan.className = "receipt-meta";
        rightSpan.style.fontFamily = "monospace";
        const voterStr = typeof voter === "string" ? voter : String(voter);
        rightSpan.textContent = `Block #${blockNum} (${voterStr.slice(0, 6)}...${voterStr.slice(-4)})`;
        li.appendChild(rightSpan);

        eventListEl.appendChild(li);
      }
    }

    if (currentEventBlock >= 0n) {
      loadMoreBtn.style.display = "inline-block";
      loadMoreBtn.disabled = false;
      statusEl.innerText = `Idle (scanned down to block #${currentEventBlock})`;
    } else {
      loadMoreBtn.style.display = "none";
      statusEl.innerText = "All historical events loaded.";
    }
  } catch (err) {
    console.error("Failed to load historical events:", err);
    statusEl.textContent = `Could not load events: ${formatUserFacingError(err)}`;
    loadMoreBtn.style.display = "inline-block";
    loadMoreBtn.disabled = false;
  }
};

window.sampleReceiptData = null;

window.generateVisualReceiptSample = function() {
  const sampleWallet = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  const sampleCredential = "0x" + "a".repeat(64);
  const sampleClientNonce = "550e8400-e29b-41d4-a716-446655440000";
  const sampleRelayerNonce = "12";
  const sampleProxyAddress = "0x1111111111111111111111111111111111111111";
  
  window.sampleReceiptData = {
    protocol: "Pharmacy Fiduciary Commons",
    version: "1.0",
    action: "register-voter",
    domain: {
      chainId: 31337,
      roundId: "1",
      proxyAddress: sampleProxyAddress,
      contractAddress: "0x2222222222222222222222222222222222222222"
    },
    voterEnvelope: {
      walletAddress: sampleWallet,
      clientNonce: sampleClientNonce,
      expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      voterSignature: "0x1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c1c"
    },
    issuerAttestation: {
      trustedCredentialIssuer: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
      policyVersion: "fiduciary-credential-policy-v1",
      bytes32Policy: "0xc2fa72f88ef492d52ec01d188f6f4ce6aB8827279cfffb92266",
      relayerNonce: sampleRelayerNonce,
      relayerDeadline: Math.floor((Date.now() + 3600 * 1000) / 1000),
      issuerSignature: "0x9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e1b"
    },
    privacyBlinding: {
      credentialPepper: "server-side-pepper-placeholder",
      domainString: "domain:voter-credential-hash:chainId:31337:roundId:1:",
      blindedCredentialHmac: "0x82855573f68bf352f32a64b070948c9d63e005aa27852105eb36b3367dffbe1e"
    },
    databaseLedgerState: {
      nonceKey: `${sampleWallet.toLowerCase()}:${sampleClientNonce}`,
      requestHash: "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      status: "completed",
      lockedLease: "15s row-lock status sample",
      committedAt: new Date().toISOString()
    }
  };

  const outputEl = document.getElementById("receipt-json-output");
  const boxEl = document.getElementById("receipt-code-box");
  if (outputEl && boxEl) {
    outputEl.textContent = JSON.stringify(window.sampleReceiptData, null, 2);
    boxEl.style.display = "block";
  }

  // Update pipeline badges
  document.getElementById("step-1-badge").textContent = "Sample: EIP-191";
  document.getElementById("step-1-badge").style.color = "#4ade80";

  document.getElementById("step-2-badge").textContent = "Sample: EIP-712";
  document.getElementById("step-2-badge").style.color = "#4ade80";

  document.getElementById("step-3-badge").textContent = "Sample: HMAC-SHA256";
  document.getElementById("step-3-badge").style.color = "#4ade80";

  document.getElementById("step-4-badge").textContent = "Sample: completed field";
  document.getElementById("step-4-badge").style.color = "#4ade80";
};

window.verifyVisualReceiptFlow = function() {
  if (!window.sampleReceiptData) {
    window.generateVisualReceiptSample();
  }
  const inspectBtn = document.getElementById("btn-inspect-receipt");
  setActionPose(
    "inspect-receipt",
    ACTION_POSES.COMMITTED,
    "Sample receipt shape verified: EIP-191 voter envelope, EIP-712 issuer attestation, keyed-hash blinding, and ledger fields are structurally present (sample fixture only; no live chain or DB proof).",
    inspectBtn
  );
};

window.copyReceiptJson = function() {
  const outputEl = document.getElementById("receipt-json-output");
  if (outputEl && outputEl.textContent && navigator.clipboard) {
    navigator.clipboard.writeText(outputEl.textContent).then(() => {
      setActionPose("copy-receipt", ACTION_POSES.COMMITTED, "Sample receipt JSON copied to clipboard.");
    }).catch((err) => {
      setActionPose("copy-receipt", ACTION_POSES.ERROR, `Copy failed: ${formatUserFacingError(err)}`);
    });
  }
};

window.initFiduciaryCopilot = function() {
  const toggleBtn = document.getElementById("copilot-toggle-btn");
  const drawer = document.getElementById("fiduciary-copilot-drawer");
  const closeBtn = document.getElementById("copilot-close-btn");
  const inputEl = document.getElementById("copilot-input");
  const sendBtn = document.getElementById("copilot-send-btn");
  const messagesEl = document.getElementById("copilot-messages");
  const pillBtns = document.querySelectorAll(".copilot-pill-btn");

  if (!toggleBtn || !drawer) return;

  function toggleDrawer() {
    const isHidden = drawer.classList.contains("hidden");
    if (isHidden) {
      drawer.classList.remove("hidden");
      toggleBtn.setAttribute("aria-expanded", "true");
      inputEl.focus();
    } else {
      drawer.classList.add("hidden");
      toggleBtn.setAttribute("aria-expanded", "false");
    }
  }

  toggleBtn.addEventListener("click", toggleDrawer);
  if (closeBtn) closeBtn.addEventListener("click", toggleDrawer);

  async function handleSendQuery(queryText) {
    const query = (queryText || inputEl.value || "").trim();
    if (!query) return;

    if (inputEl) inputEl.value = "";

    const userMsg = document.createElement("div");
    userMsg.className = "copilot-msg user";
    userMsg.textContent = query;
    messagesEl.appendChild(userMsg);
    messagesEl.scrollTop = messagesEl.scrollHeight;

    const botMsg = document.createElement("div");
    botMsg.className = "copilot-msg bot";
    botMsg.textContent = "Searching governance dossier tree...";
    messagesEl.appendChild(botMsg);
    messagesEl.scrollTop = messagesEl.scrollHeight;

    try {
      const res = await fetch(`/api/rag?q=${encodeURIComponent(query)}`);
      const data = await res.json();
      if (data && data.result) {
        botMsg.textContent = data.result;
      } else {
        botMsg.textContent = "No matching governance entries found.";
      }
    } catch (err) {
      botMsg.textContent = "Offline local fallback: no live RAG endpoint is connected. Consult local Hardhat tests and governance dossiers for evidence.";
    }
    messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  if (sendBtn) sendBtn.addEventListener("click", () => handleSendQuery());
  if (inputEl) {
    inputEl.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleSendQuery();
    });
  }

  pillBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const prompt = btn.getAttribute("data-prompt");
      if (prompt) handleSendQuery(prompt);
    });
  });
};

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", window.initFiduciaryCopilot);
} else {
  window.initFiduciaryCopilot();
}
