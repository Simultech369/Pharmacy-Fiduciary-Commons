const { expect } = require("chai");
const { execFileSync } = require("child_process");
const path = require("path");

describe("Mythril viaIR Bytecode Triage Gate (scripts/run_mythril_ci.py)", function () {
  this.timeout(30000);
  const repoRoot = path.resolve(__dirname, "..");
  const pythonBin = process.env.PYTHON_BIN || "python";

  function runPythonJson(code) {
    const out = execFileSync(pythonBin, ["-B", "-"], {
      cwd: repoRoot,
      input: code,
      encoding: "utf-8"
    });
    return JSON.parse(out.trim());
  }

  it("triages the three proven Solidity 0.8.20 viaIR SWC-101 compiler idioms only", () => {
    const result = runPythonJson(`
import json, sys
sys.path.insert(0, "scripts")
import run_mythril_ci as m

# 0: CALLDATASIZE (36)
# 1: PUSH1 0x03 (60 03)
# 3: NOT (19)
# 4: ADD (01)         <-- Pattern 1 PC = 4
# 5: SLT (12)
# 6: PUSH1 0x1f (60 1f)
# 8: NOT (19)
# 9: DUP2 (81)
# 10: ADD (01)        <-- Pattern 2 PC = 10
# 11: PUSH1 0x41 (60 41)
# 13: SUB (03)        <-- Pattern 3 PC = 13
# 14: PUSH2 0x0020 (61 00 20)
# 17: JUMPI (57)
bytecode = "366003190112601f19810160410361002057"
issues = [
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 4},
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 10},
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 13},
]
sev, blocking, reasons = m.evaluate_contract_issues("TestContract", bytecode, issues)
print(json.dumps({"sev": sev, "blocking": blocking, "reasons": reasons}))
`);

    expect(result.sev.BlockingHigh).to.equal(0);
    expect(result.sev.TriagedViaIR).to.equal(3);
    expect(result.blocking).to.have.lengthOf(0);
    expect(result.reasons).to.deep.equal({
      viaIR_abi_calldatasize_guard: 1,
      viaIR_abi_word_alignment: 1,
      viaIR_equality_sub_jumpi: 1
    });
  });

  it("fails closed on real unchecked arithmetic SWC-101 and any non-SWC-101 High/Medium finding", () => {
    const result = runPythonJson(`
import json, sys
sys.path.insert(0, "scripts")
import run_mythril_ci as m

# 0: PUSH1 0x01 (60 01)
# 2: PUSH1 0x02 (60 02)
# 4: ADD (01)            <-- Real unchecked ADD PC = 4 (must BLOCK)
# 5: PUSH1 0x00 (60 00)
# 7: MSTORE (52)
# 8: SUB (03)            <-- Real unchecked SUB PC = 8, followed by MSTORE not JUMPI (must BLOCK)
# 9: PUSH1 0x20 (60 20)
# 11: MSTORE (52)
# 12: CALLDATASIZE (36)
# 13: PUSH1 0x03 (60 03)
# 15: NOT (19)
# 16: ADD (01)           <-- viaIR prologue PC = 16, but SWC-107 High (must BLOCK)
# 17: SLT (12)
bytecode = "600160020160005203602052366003190112"
issues = [
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 4},
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 8},
    {"severity": "High", "swc-id": "107", "title": "Reentrancy", "address": 16},
    {"severity": "Medium", "swc-id": "110", "title": "Assert Violation", "address": 16},
    {"severity": "Low", "swc-id": "116", "title": "Timestamp Dependence", "address": 0},
]
sev, blocking, reasons = m.evaluate_contract_issues("TestContract", bytecode, issues)
print(json.dumps({"sev": sev, "blocking": blocking, "reasons": reasons}))
`);

    expect(result.sev.BlockingHigh).to.equal(3);
    expect(result.sev.TriagedViaIR).to.equal(0);
    expect(result.sev.Medium).to.equal(1);
    expect(result.sev.Low).to.equal(1);
    expect(result.blocking).to.have.lengthOf(4);
  });

  it("does not misparse PUSH immediate bytes as opcodes and fails closed on unknown PCs", () => {
    const result = runPythonJson(`
import json, sys
sys.path.insert(0, "scripts")
import run_mythril_ci as m

# 0: PUSH5 36 60 03 19 01 (64 3660031901) -- fake pattern inside PUSH5 immediate
# 6: SLT (12)
bytecode = "64366003190112"
issues = [
    {"severity": "High", "swc-id": "101", "title": "Integer Arithmetic Bugs", "address": 5},
]
sev, blocking, _ = m.evaluate_contract_issues("TestContract", bytecode, issues)
print(json.dumps({"sev": sev, "blocking": blocking}))
`);

    expect(result.sev.BlockingHigh).to.equal(1);
    expect(result.sev.TriagedViaIR).to.equal(0);
    expect(result.blocking).to.have.lengthOf(1);
  });

  it("validates EIP-170 runtime bytecode extraction for all 5 core contracts", function () {
    const hre = require("hardhat");
    if (hre.__SOLIDITY_COVERAGE_RUNNING || hre.network.name === "soliditycoverage") {
      this.skip();
    }
    const out = execFileSync(pythonBin, ["scripts/run_mythril_ci.py", "--verify-extraction-only"], {
      cwd: repoRoot,
      encoding: "utf-8"
    });
    expect(out).to.include("[OK] PBMRebateTreasury:");
    expect(out).to.include("[OK] TreasuryDisputeLib:");
    expect(out).to.include("[OK] TreasuryVerifier:");
    expect(out).to.include("[OK] PatientFundParticipatoryBudgeting:");
    expect(out).to.include("[OK] PharmacyMutualCredit:");
  });
});
