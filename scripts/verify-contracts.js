/* eslint-disable no-console */

const hre = require("hardhat");

function requireEnv(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required env var: ${name}`);
  }
  return value;
}

function parseAddressList(value) {
  if (!value) return [];
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function resolveTimelockExecutors() {
  if (process.env.TIMELOCK_EXECUTORS) {
    return parseAddressList(process.env.TIMELOCK_EXECUTORS);
  }
  if (process.env.ALLOW_OPEN_TIMELOCK_EXECUTOR === "true") {
    return [hre.ethers.ZeroAddress];
  }
  throw new Error(
    "TIMELOCK_EXECUTORS is required. Set ALLOW_OPEN_TIMELOCK_EXECUTOR=true only if open timelock execution is intentional."
  );
}

async function main() {
  const timelockAddress = requireEnv("TIMELOCK_ADDRESS");
  const treasuryAddress = requireEnv("TREASURY_ADDRESS");
  const disputeLibAddress = requireEnv("DISPUTE_LIB_ADDRESS");

  const token = requireEnv("TOKEN");
  const patientFund = requireEnv("PATIENT_FUND");
  const environmentalFund = requireEnv("ENVIRONMENTAL_FUND");
  const council = requireEnv("COUNCIL");
  const rootConfirmer = requireEnv("ROOT_CONFIRMER");
  const guardian = requireEnv("GUARDIAN");

  const initialDailyCap = BigInt(process.env.INITIAL_DAILY_CAP ?? "0");
  if (initialDailyCap === 0n) {
    throw new Error("INITIAL_DAILY_CAP must be a non-zero integer.");
  }
  const minimumEpochVolume = BigInt(process.env.MINIMUM_EPOCH_VOLUME ?? "0");
  if (minimumEpochVolume === 0n) {
    throw new Error("MINIMUM_EPOCH_VOLUME must be a non-zero integer in token base units.");
  }

  const minDelaySeconds = BigInt(process.env.TIMELOCK_MIN_DELAY_SECONDS ?? "172800");
  const timelockProposers = parseAddressList(process.env.TIMELOCK_PROPOSERS ?? council);
  const timelockExecutors = resolveTimelockExecutors();
  const timelockAdmin = requireEnv("TIMELOCK_ADMIN");

  console.log("Verifying TimelockController at:", timelockAddress);
  try {
    await hre.run("verify:verify", {
      address: timelockAddress,
      constructorArguments: [
        minDelaySeconds.toString(),
        timelockProposers,
        timelockExecutors,
        timelockAdmin,
      ],
    });
    console.log("TimelockController verification complete.");
  } catch (error) {
    console.warn("TimelockController verification failed or already verified:", error.message);
  }

  console.log("Verifying TreasuryDisputeLib at:", disputeLibAddress);
  try {
    await hre.run("verify:verify", {
      address: disputeLibAddress,
      constructorArguments: [],
    });
    console.log("TreasuryDisputeLib verification complete.");
  } catch (error) {
    console.warn("TreasuryDisputeLib verification failed or already verified:", error.message);
  }

  console.log("Verifying PBMRebateTreasury at:", treasuryAddress);
  try {
    await hre.run("verify:verify", {
      address: treasuryAddress,
      libraries: {
        TreasuryDisputeLib: disputeLibAddress,
      },
      constructorArguments: [
        token,
        patientFund,
        environmentalFund,
        initialDailyCap.toString(),
        minimumEpochVolume.toString(),
        council,
        rootConfirmer,
        timelockAddress,
        guardian,
      ],
    });
    console.log("PBMRebateTreasury verification complete.");
  } catch (error) {
    console.warn("PBMRebateTreasury verification failed or already verified:", error.message);
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
