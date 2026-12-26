const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("ethers");

function sanitizeWarning(msg) {
  if (!msg) return "";
  let sanitized = msg;
  // 1. Redact http/https URLs (with or without credentials) before scanning
  //    key/value patterns so URL path segments such as `/mykey:` are not
  //    mistaken for standalone credential fields.
  sanitized = sanitized.replace(/https?:\/\/[^\s'"\(\)\[\]]+/gi, (url) => {
    const trailing = url.match(/[.,:;!]+$/);
    return "[URL_REDACTED]" + (trailing ? trailing[0] : "");
  });
  // 2. Redact credentials or auth tokens in standard key/value patterns.
  sanitized = sanitized.replace(/(key|auth|api-key|secret|password|pass|token|credential)\s*[=:]\s*[^\s,;]+/gi, "$1=[REDACTED]");
  sanitized = sanitized.replace(/\bauthorization\s*:\s*(?:bearer\s+)?[^\s,;]+/gi, "authorization: [REDACTED]");
  // 3. Redact Windows absolute paths
  sanitized = sanitized.replace(/[a-zA-Z]:\\[^\s'"\(\)\[\]]+/g, (pathStr) => {
    const trailing = pathStr.match(/[.,:;!]+$/);
    return "[PATH_REDACTED]" + (trailing ? trailing[0] : "");
  });
  // 4. Redact Unix absolute paths that look user-specific or system-specific
  sanitized = sanitized.replace(/\/[^\s'"\(\)\[\]]*\/(?:home|users|desktop|documents|downloads|appdata)\/[^\s'"\(\)\[\]]*/gi, (pathStr) => {
    const trailing = pathStr.match(/[.,:;!]+$/);
    return "[PATH_REDACTED]" + (trailing ? trailing[0] : "");
  });
  sanitized = sanitized.replace(/\/(?:home|users)\/[^\s'"\(\)\[\]]*/gi, (pathStr) => {
    const trailing = pathStr.match(/[.,:;!]+$/);
    return "[PATH_REDACTED]" + (trailing ? trailing[0] : "");
  });
  return sanitized;
}

function usage() {
  console.log(`
Usage:
  node scripts/export-portability.js --exporter <address> [options]

Options:
  --rpc <url>               Ethereum JSON-RPC URL (default: http://127.0.0.1:8545)
  --pb <address>             PatientFundParticipatoryBudgeting address (default: 0x5FbDB2315678afecb367f032d93F642f64180aa3)
  --treasury <address>       PBMRebateTreasury address (default: 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0)
  --merkle <path>           Path to allocations Merkle tree file (default: merkle.json)
  --out <path>              Path to write JSON export (default: exports/<exporter>.json)
  --from-block <num>        Start block for historical event queries (default: 0)
  --to-block <num>          End block for historical event queries (default: latest)
  --allow-partial           Allow script to proceed and export even if queries/files fail
  --allow-unbounded-query   Allow query from block 0 on public networks
`);
}

function parseArgs(argv) {
  const args = {
    exporter: null,
    rpc: "http://127.0.0.1:8545",
    pb: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    treasury: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
    merkle: "merkle.json",
    out: null,
    fromBlock: "0",
    toBlock: "latest",
    allowPartial: false,
    allowUnboundedQuery: false
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--exporter") args.exporter = argv[i + 1];
    else if (arg === "--rpc") args.rpc = argv[i + 1];
    else if (arg === "--pb") args.pb = argv[i + 1];
    else if (arg === "--treasury") args.treasury = argv[i + 1];
    else if (arg === "--merkle") args.merkle = argv[i + 1];
    else if (arg === "--out") args.out = argv[i + 1];
    else if (arg === "--from-block") args.fromBlock = argv[i + 1];
    else if (arg === "--to-block") args.toBlock = argv[i + 1];
    else if (arg === "--allow-partial") args.allowPartial = true;
    else if (arg === "--allow-unbounded-query") args.allowUnboundedQuery = true;
  }

  return args;
}

const TREASURY_ABI = [
  "event Claimed(uint256 indexed epoch, address indexed pharmacy, uint256 grossAmount, uint256 netToPharmacy, uint256 patientShare)",
  "event PartialSettlementRecorded(uint256 indexed epoch, address indexed pharmacy, uint256 paidGross, uint256 carriedGross, bool isExclusion)",
  "event CarriedSettlementPaid(uint256 indexed epoch, address indexed pharmacy, address indexed recipient, uint256 paidGross, uint256 remainingCarry, bool isExclusion)",
  "event ClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash)",
  "event ExclusionClaimFlagged(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bytes32 indexed evidenceHash)",
  "event ClaimResolved(uint256 indexed epoch, address indexed pharmacy, uint256 amount, uint8 resolution, bool isExclusion, bytes32 indexed evidenceHash)",
  "event ClaimDisputeRetracted(uint256 indexed epoch, address indexed pharmacy, uint256 amount, bool isExclusion, bool epochWasRecalled)",
  "function epochMerkleRoot(uint256 epoch) view returns (bytes32)",
  "function accruedPatientFund() view returns (uint256)",
  "function solvencyCheck() view returns (bool isSolvent, uint256 delta, uint256 expectedBalance, uint256 actualBalance)",
  "function ring1State(address account) view returns (uint256 minDeposit, uint256 exclusionBond, bool requireCredential, uint256 totalBonds, uint256 totalCarried, uint256 carriedRoot, uint256 carriedExclusion, bool appealOpen, bool trustedIssuer)"
];

const PB_ABI = [
  "event VoteCast(uint256 indexed roundId, uint256 indexed projectId, address indexed voter)",
  "function roundProjects(uint256 roundId, uint256 projectId) view returns (string title, address recipient, uint256 voteCount, bool active)",
  "function subordinatedCouncilRefund() view returns (uint256)",
  "function claimableSubordinatedRefund() view returns (uint256)",
  "function currentSolvencyShortfall() view returns (uint256)",
  "function totalDebt() view returns (uint256)",
  "function requiredSolvencyBalance() view returns (uint256)",
  "function totalUnclaimedShares() view returns (uint256)",
  "function recycledMatchingPool() view returns (uint256)"
];


async function queryFilterChunked(contract, filter, fromBlock, toBlock) {
  const events = [];
  const chunkLimit = 50000n;
  let current = fromBlock;
  while (current <= toBlock) {
    let end = current + chunkLimit - 1n;
    if (end > toBlock) end = toBlock;
    console.log(`Querying events from block ${current} to ${end}...`);
    const batch = await contract.queryFilter(filter, current, end);
    events.push(...batch);
    current = end + 1n;
  }
  return events;
}

async function main(opts = {}) {
  const args = parseArgs(process.argv.slice(2));
  let isPartialExport = false;
  const exportWarnings = [];

  const exporterAddress = opts.exporter || args.exporter;
  const rpcUrl = opts.rpc || args.rpc;
  const treasuryAddress = opts.treasury || args.treasury;
  const pbAddress = opts.pb || args.pb;
  const merklePathInput = opts.merkle || args.merkle;
  const outPathInput = opts.out || args.out;
  const fromBlockInput = opts.fromBlock || args.fromBlock || "0";
  const toBlockInput = opts.toBlock || args.toBlock || "latest";

  if (!exporterAddress) {
    usage();
    process.exitCode = 1;
    return;
  }

  const exporter = ethers.getAddress(exporterAddress);
  console.log(`Starting portability export for participant: ${exporter}`);

  const provider = opts.provider || new ethers.JsonRpcProvider(rpcUrl);
  const treasury = new ethers.Contract(treasuryAddress, TREASURY_ABI, provider);
  const pb = new ethers.Contract(pbAddress, PB_ABI, provider);
  const network = await provider.getNetwork();

  const latestBlock = BigInt(await provider.getBlockNumber());
  const fromBlock = BigInt(fromBlockInput);
  const toBlock = toBlockInput === "latest" ? latestBlock : BigInt(toBlockInput);

  // Enforce explicit from-block for non-local networks after numeric parsing so
  // equivalent zero forms such as 0x0 cannot bypass the guard.
  const isLocalNetwork = network.chainId === 31337n || network.chainId === 1337n;
  if (!isLocalNetwork && fromBlock === 0n && !args.allowUnboundedQuery && !opts.allowUnboundedQuery) {
    throw new Error("Safety violation: A non-zero --from-block must be specified for non-local networks (or use --allow-unbounded-query to override).");
  }

  if (fromBlock > toBlock) {
    throw new Error(`Invalid block range: from-block (${fromBlock}) is greater than to-block (${toBlock}).`);
  }

  // 1. Fetch claims & Ring-1 settlement/dispute events from PBMRebateTreasury
  console.log("Fetching claimed and Ring-1 events...");
  const claimFilter = treasury.filters.Claimed(null, exporter);
  let claimEvents = [];
  try {
    claimEvents = await queryFilterChunked(treasury, claimFilter, fromBlock, toBlock);
  } catch (err) {
    if (!args.allowPartial && !opts.allowPartial) {
      throw err;
    }
    isPartialExport = true;
    exportWarnings.push(sanitizeWarning(`Could not fetch Claimed events: ${err.message}`));
    console.log("Warning:", exportWarnings.at(-1));
  }

  async function safeQueryTreasuryEvents(label, filter) {
    try {
      return await queryFilterChunked(treasury, filter, fromBlock, toBlock);
    } catch (err) {
      if (!args.allowPartial && !opts.allowPartial) {
        throw err;
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Could not fetch ${label} events: ${err.message}`));
      console.log("Warning:", exportWarnings.at(-1));
      return [];
    }
  }

  const partialEvents = await safeQueryTreasuryEvents("PartialSettlementRecorded", treasury.filters.PartialSettlementRecorded(null, exporter));
  const carriedEvents = await safeQueryTreasuryEvents("CarriedSettlementPaid", treasury.filters.CarriedSettlementPaid(null, exporter));
  const flaggedNormalEvents = await safeQueryTreasuryEvents("ClaimFlagged", treasury.filters.ClaimFlagged(null, exporter));
  const flaggedExclusionEvents = await safeQueryTreasuryEvents("ExclusionClaimFlagged", treasury.filters.ExclusionClaimFlagged(null, exporter));
  const resolvedEvents = await safeQueryTreasuryEvents("ClaimResolved", treasury.filters.ClaimResolved(null, exporter));
  const retractedEvents = await safeQueryTreasuryEvents("ClaimDisputeRetracted", treasury.filters.ClaimDisputeRetracted(null, exporter));

  const rootPartialByTxHash = new Map();
  for (const ev of partialEvents) {
    const [, , paidGross, carriedGross, isExclusion] = ev.args;
    if (!isExclusion) {
      rootPartialByTxHash.set(ev.transactionHash.toLowerCase(), { paidGross, carriedGross });
    }
  }

  const txSigCache = new Map();
  async function getTxSignature(txHash) {
    const key = txHash.toLowerCase();
    if (txSigCache.has(key)) return txSigCache.get(key);
    let txSignature = "0x";
    try {
      const tx = await provider.getTransaction(txHash);
      if (tx && tx.signature) {
        txSignature = tx.signature.serialized;
      }
    } catch (err) {
      if (!args.allowPartial && !opts.allowPartial) {
        throw err;
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Could not fetch tx details for ${txHash}: ${err.message}`));
      console.log("Warning:", exportWarnings.at(-1));
    }
    txSigCache.set(key, txSignature);
    return txSignature;
  }

  const claims = [];
  const receipts = [];

  for (const event of claimEvents) {
    const [epoch, pharmacy, grossAmount, netToPharmacy, patientShare] = event.args;
    
    // Get transaction for signature/block details
    let claimedAt = new Date().toISOString();
    try {
      const block = await provider.getBlock(event.blockHash);
      if (block) {
        claimedAt = new Date(Number(block.timestamp) * 1000).toISOString();
      }
    } catch (err) {
      if (!args.allowPartial && !opts.allowPartial) {
        throw err;
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Could not fetch block details for ${event.transactionHash}: ${err.message}`));
      console.log("Warning:", exportWarnings.at(-1));
    }
    const txSignature = await getTxSignature(event.transactionHash);

    const partialMatch = rootPartialByTxHash.get(event.transactionHash.toLowerCase());
    const carriedGross = partialMatch && partialMatch.carriedGross > 0n ? partialMatch.carriedGross : 0n;
    const status = carriedGross > 0n ? "partial" : "resolved";

    const claimId = `claim-${epoch}-${pharmacy}`;
    claims.push({
      claimId,
      pharmacyAddress: pharmacy,
      syntheticDemoFields: {
        patientId: `patient-epoch-${epoch.toString()}`,
        ndc: "unavailable-off-chain",
        quantity: 1,
        metadataProvenance: "synthetic-placeholder"
      },
      claimedAt,
      status,
      transactionHash: event.transactionHash
    });

    const claimDetails = {
      type: "Claimed",
      epoch: Number(epoch),
      grossAmount: grossAmount.toString(),
      netToPharmacy: netToPharmacy.toString(),
      patientShare: patientShare.toString()
    };
    if (carriedGross > 0n) {
      claimDetails.carriedGross = carriedGross.toString();
    }

    receipts.push({
      receiptId: `receipt-${event.transactionHash}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: claimDetails
    });
  }

  for (const event of partialEvents) {
    const [epoch, pharmacy, paidGross, carriedGross, isExclusion] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-partial-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "PartialSettlementRecorded",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        paidGross: paidGross.toString(),
        carriedGross: carriedGross.toString(),
        isExclusion: Boolean(isExclusion)
      }
    });
  }

  for (const event of carriedEvents) {
    const [epoch, pharmacy, recipient, paidGross, remainingCarry, isExclusion] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-carried-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "CarriedSettlementPaid",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        recipient: ethers.getAddress(recipient),
        paidGross: paidGross.toString(),
        remainingCarry: remainingCarry.toString(),
        isExclusion: Boolean(isExclusion)
      }
    });
  }

  for (const event of flaggedNormalEvents) {
    const [epoch, pharmacy, amount, evidenceHash] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-flag-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "ClaimFlagged",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        amount: amount.toString(),
        evidenceHash
      }
    });
  }

  for (const event of flaggedExclusionEvents) {
    const [epoch, pharmacy, amount, evidenceHash] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-excl-flag-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "ExclusionClaimFlagged",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        amount: amount.toString(),
        evidenceHash
      }
    });
  }

  for (const event of resolvedEvents) {
    const [epoch, pharmacy, amount, resolution, isExclusion, evidenceHash] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-resolve-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "ClaimResolved",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        amount: amount.toString(),
        resolution: Number(resolution),
        isExclusion: Boolean(isExclusion),
        evidenceHash
      }
    });
  }

  for (const event of retractedEvents) {
    const [epoch, pharmacy, amount, isExclusion, epochWasRecalled] = event.args;
    const txSignature = await getTxSignature(event.transactionHash);
    receipts.push({
      receiptId: `receipt-retract-${event.transactionHash}-${event.index}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(treasuryAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "ClaimDisputeRetracted",
        epoch: Number(epoch),
        pharmacy: ethers.getAddress(pharmacy),
        amount: amount.toString(),
        isExclusion: Boolean(isExclusion),
        epochWasRecalled: Boolean(epochWasRecalled)
      }
    });
  }

  // 2. Fetch Merkle Proofs from one or more local Merkle tree allocations files
  console.log("Reading Merkle allocations file(s)...");
  const merkleProofs = [];
  const rawMerkleInputs = Array.isArray(opts.merkleFiles)
    ? opts.merkleFiles
    : String(merklePathInput || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

  const epochRoots = new Map();
  for (const ev of claimEvents) {
    const ep = Number(ev.args[0]);
    if (!epochRoots.has(ep)) {
      try {
        epochRoots.set(ep, (await treasury.epochMerkleRoot(ep)).toLowerCase());
      } catch (_err) {
        epochRoots.set(ep, "");
      }
    }
  }

  const parsedMerklePackages = [];
  for (const candidate of rawMerkleInputs) {
    const resolvedPath = path.resolve(process.cwd(), candidate);
    if (fs.existsSync(resolvedPath)) {
      try {
        const merkleData = JSON.parse(fs.readFileSync(resolvedPath, "utf8"));
        parsedMerklePackages.push(merkleData);
      } catch (err) {
        if (!args.allowPartial && !opts.allowPartial) {
          throw new Error(`Failed to parse Merkle allocations file: ${err.message}`);
        }
        isPartialExport = true;
        exportWarnings.push(sanitizeWarning(`Failed to parse Merkle allocations file: ${err.message}`));
        console.log("Warning:", exportWarnings.at(-1));
      }
    } else {
      if (!args.allowPartial && !opts.allowPartial) {
        throw new Error(`Merkle tree file not found at ${candidate}.`);
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Merkle tree file not found at ${candidate}. Skipping proof export.`));
      console.log("Warning:", exportWarnings.at(-1));
    }
  }

  const seenProofKeys = new Set();
  for (const merkleData of parsedMerklePackages) {
    const root = merkleData.root || "";
    const entries = merkleData.entries || [];
    const entry = entries.find((e) => ethers.getAddress(e.pharmacy) === exporter);
    if (!entry) continue;

    // Bind proof to every matching claimEvent whose epoch root matches this Merkle root
    const matchingClaimEvents = claimEvents.filter((ev) => {
      const ep = Number(ev.args[0]);
      const onChainRoot = epochRoots.get(ep);
      return onChainRoot && onChainRoot === root.toLowerCase();
    });

    const targetBlocks = matchingClaimEvents.length > 0
      ? matchingClaimEvents.map((ev) => ev.blockNumber)
      : [claimEvents.length > 0 ? claimEvents[0].blockNumber : 0];

    for (const blockNumber of targetBlocks) {
      const dedupeKey = `${root.toLowerCase()}:${blockNumber}`;
      if (seenProofKeys.has(dedupeKey)) continue;
      seenProofKeys.add(dedupeKey);
      merkleProofs.push({
        claimRoot: root,
        proof: entry.proof,
        leafIndex: entry.index,
        pharmacy: ethers.getAddress(entry.pharmacy),
        grossAmount: entry.grossAmount.toString(),
        eligibleCap: entry.eligibleCap.toString(),
        blockNumber
      });
      console.log(`✅ Found Merkle proof allocation entry (block ${blockNumber}).`);
    }
  }

  const hasMerkleEntry = merkleProofs.length > 0;

  if (claims.length > 0 && !hasMerkleEntry) {
    if (!args.allowPartial && !opts.allowPartial) {
      throw new Error("Safety violation: Claims exist in export but no matching Merkle proof was found in allocations file.");
    }
    isPartialExport = true;
    exportWarnings.push("Safety violation: Claims exist in export but no matching Merkle proof was found in allocations file.");
  }

  // 3. Fetch Votes from PatientFundParticipatoryBudgeting VoteCast events
  console.log("Fetching vote cast events...");
  const voteFilter = pb.filters.VoteCast(null, null, exporter);
  let voteEvents = [];
  try {
    voteEvents = await queryFilterChunked(pb, voteFilter, fromBlock, toBlock);
  } catch (err) {
    if (!args.allowPartial && !opts.allowPartial) {
      throw err;
    }
    isPartialExport = true;
    exportWarnings.push(sanitizeWarning(`Could not fetch VoteCast events: ${err.message}`));
    console.log("Warning:", exportWarnings.at(-1));
  }

  const votes = [];

  for (const event of voteEvents) {
    const [roundId, projectId, voter] = event.args;

    // Get project title
    let projectTitle = `Project #${projectId}`;
    try {
      const proj = await pb.roundProjects(roundId, projectId);
      if (proj && proj.title) {
        projectTitle = proj.title;
      }
    } catch (err) {
      if (!args.allowPartial && !opts.allowPartial) {
        throw err;
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Could not fetch project details for project ${projectId} in round ${roundId}: ${err.message}`));
      console.log("Warning:", exportWarnings.at(-1));
    }

    // Get tx details
    let txSignature = "0x";
    try {
      const tx = await provider.getTransaction(event.transactionHash);
      if (tx && tx.signature) {
        txSignature = tx.signature.serialized;
      }
    } catch (err) {
      if (!args.allowPartial && !opts.allowPartial) {
        throw err;
      }
      isPartialExport = true;
      exportWarnings.push(sanitizeWarning(`Could not fetch transaction details for ${event.transactionHash}: ${err.message}`));
      console.log("Warning:", exportWarnings.at(-1));
    }

    votes.push({
      voter,
      project: projectTitle,
      weight: "1", // quadratic matching vote weight increments by 1 unit
      signature: txSignature,
      epoch: Number(roundId)
    });

    receipts.push({
      receiptId: `receipt-${event.transactionHash}`,
      hash: event.transactionHash,
      signature: txSignature,
      chainId: network.chainId.toString(),
      contractAddress: ethers.getAddress(pbAddress),
      blockNumber: event.blockNumber,
      blockHash: event.blockHash,
      logIndex: event.index,
      details: {
        type: "VoteCast",
        roundId: Number(roundId),
        projectId: Number(projectId),
        projectTitle
      }
    });
  }

  // 3B. Capture pinned-block Ring-1 & PB solvency snapshot at toBlock
  let solvencySnapshot = null;
  try {
    const blockOverrides = { blockTag: toBlock };
    const [
      accruedPatientFund,
      solvencyCheck,
      ring1,
      subordinatedCouncilRefund,
      claimableSubordinatedRefund,
      currentSolvencyShortfall,
      totalDebt,
      requiredSolvencyBalance,
      totalUnclaimedShares,
      recycledMatchingPool
    ] = await Promise.all([
      treasury.accruedPatientFund(blockOverrides),
      treasury.solvencyCheck(blockOverrides),
      treasury.ring1State(exporter, blockOverrides),
      pb.subordinatedCouncilRefund(blockOverrides),
      pb.claimableSubordinatedRefund(blockOverrides),
      pb.currentSolvencyShortfall(blockOverrides),
      pb.totalDebt(blockOverrides),
      pb.requiredSolvencyBalance(blockOverrides),
      pb.totalUnclaimedShares(blockOverrides),
      pb.recycledMatchingPool(blockOverrides)
    ]);

    solvencySnapshot = {
      snapshotBlockNumber: Number(toBlock),
      treasury: {
        accruedPatientFund: accruedPatientFund.toString(),
        totalBonds: ring1.totalBonds.toString(),
        totalCarried: ring1.totalCarried.toString(),
        carriedRoot: ring1.carriedRoot.toString(),
        carriedExclusion: ring1.carriedExclusion.toString(),
        isSolvent: Boolean(solvencyCheck.isSolvent),
        solvencyDelta: solvencyCheck.delta.toString()
      },
      participatoryBudgeting: {
        subordinatedCouncilRefund: subordinatedCouncilRefund.toString(),
        claimableSubordinatedRefund: claimableSubordinatedRefund.toString(),
        currentSolvencyShortfall: currentSolvencyShortfall.toString(),
        totalDebt: totalDebt.toString(),
        requiredSolvencyBalance: requiredSolvencyBalance.toString(),
        totalUnclaimedShares: totalUnclaimedShares.toString(),
        recycledMatchingPool: recycledMatchingPool.toString()
      }
    };
  } catch (err) {
    if (!args.allowPartial && !opts.allowPartial) {
      throw err;
    }
    isPartialExport = true;
    exportWarnings.push(sanitizeWarning(`Could not capture solvency snapshot at block ${toBlock}: ${err.message}`));
    console.log("Warning:", exportWarnings.at(-1));
  }

  // 4. Assemble payload
  const payload = {
    schema_version: "1.1.0",
    is_partial: isPartialExport,
    warnings: exportWarnings,
    exporter,
    exported_at: new Date().toISOString(),
    chain: {
      chainId: network.chainId.toString(),
      treasuryAddress: ethers.getAddress(treasuryAddress),
      participatoryBudgetingAddress: ethers.getAddress(pbAddress)
    },
    ...(solvencySnapshot ? { solvencySnapshot } : {}),
    claims,
    merkle_proofs: merkleProofs,
    votes,
    receipts
  };

  const outputJson = JSON.stringify(payload, null, 2);

  // Write payload
  const outPath = outPathInput
    ? path.resolve(process.cwd(), outPathInput)
    : path.resolve(process.cwd(), "exports", `${exporter}.json`);

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, outputJson + "\n", "utf8");
  console.log(`\n==================================================`);
  console.log(`✅ PORTABILITY EXPORT GENERATED SUCCESSFULLY`);
  console.log(`==================================================`);
  console.log(`Output:      ${outPath}`);
  console.log(`Claims:      ${claims.length}`);
  console.log(`Proofs:      ${merkleProofs.length}`);
  console.log(`Votes:       ${votes.length}`);
  console.log(`Receipts:    ${receipts.length}`);
  console.log(`Note:        Off-chain clinical fields are nested under syntheticDemoFields unless independently supplied.`);
  console.log(`==================================================\n`);
}

if (require.main === module) {
  main().catch(err => {
    console.error("Export script failed:", err);
    process.exitCode = 1;
  });
}

module.exports = {
  TREASURY_ABI,
  PB_ABI,
  sanitizeWarning,
  main
};
