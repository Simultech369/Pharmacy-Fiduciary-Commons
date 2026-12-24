const { ethers } = require("hardhat");

async function deployTreasuryDisputeLib() {
  const Lib = await ethers.getContractFactory("TreasuryDisputeLib");
  const lib = await Lib.deploy();
  await lib.waitForDeployment();
  return lib.getAddress();
}

async function getTreasuryFactory(signer, disputeLibAddress) {
  const libAddr = disputeLibAddress || (await deployTreasuryDisputeLib());
  const opts = signer
    ? { signer, libraries: { TreasuryDisputeLib: libAddr } }
    : { libraries: { TreasuryDisputeLib: libAddr } };
  return ethers.getContractFactory("PBMRebateTreasury", opts);
}

module.exports = {
  deployTreasuryDisputeLib,
  getTreasuryFactory,
};
