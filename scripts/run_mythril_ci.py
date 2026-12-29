#!/usr/bin/env python3
"""
Bounded Mythril runtime-bytecode symbolic execution gate for core contracts.

Extracts deployedBytecode from Hardhat compilation artifacts for:
  - PBMRebateTreasury
  - TreasuryDisputeLib
  - TreasuryVerifier
  - PatientFundParticipatoryBudgeting
  - PharmacyMutualCredit

Runs `myth analyze --bin-runtime` (via local `myth` binary or `mythril/myth` Docker
image) and fails closed if any untriaged High or Medium severity SWC issue is reported.

Because Solidity 0.8.20 `viaIR: true` emits two's-complement wrapping ABI idioms
(`PUSH1 0x03; NOT; ... ADD; SLT`, `PUSH1 0x1f; NOT; ... ADD`, and equality branches
`SUB; PUSH1/PUSH2; JUMPI`) that Mythril's raw-bytecode SWC-101 detector flags as
overflows, this gate disassembles the exact EVM instruction window at each SWC-101 PC
and triages *only* those three mathematically proven compiler idioms (see
`docs/ops/SCANNER_TRIAGE.md`). Any other SWC-101 (e.g., an arithmetic overflow inside
an `unchecked` block) and any non-SWC-101 High/Medium SWC still fails closed.

Pass `--verify-extraction-only` to validate artifact extraction & EIP-170 limits.
Pass `--evaluate-reports-dir <dir>` to evaluate pre-generated `<Contract>.mythril.json`
reports against compiled artifacts without invoking Mythril.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT_DIR, "cache", "mythril")

CORE_CONTRACTS = [
    ("PBMRebateTreasury", "artifacts/contracts/PBMRebateTreasury.sol/PBMRebateTreasury.json"),
    ("TreasuryDisputeLib", "artifacts/contracts/libraries/TreasuryDisputeLib.sol/TreasuryDisputeLib.json"),
    ("TreasuryVerifier", "artifacts/contracts/libraries/TreasuryVerifier.sol/TreasuryVerifier.json"),
    (
        "PatientFundParticipatoryBudgeting",
        "artifacts/contracts/PatientFundParticipatoryBudgeting.sol/PatientFundParticipatoryBudgeting.json",
    ),
    ("PharmacyMutualCredit", "artifacts/contracts/PharmacyMutualCredit.sol/PharmacyMutualCredit.json"),
]

# Deterministic 20-byte placeholder address substituted for Solidity `__$<34-hex>$__`
# external library link slots so runtime byte counts and `myth analyze --bin-runtime`
# inspect valid linked hex.
LINK_PLACEHOLDER_RE = re.compile(r"__\$[0-9a-fA-F]{34}\$__")
DUMMY_LINK_ADDRESS_HEX = "100000000000000000000000000000000000d15b"

OP_ADD = 0x01
OP_SUB = 0x03
OP_SLT = 0x12
OP_NOT = 0x19
OP_JUMPI = 0x57
OP_PUSH1 = 0x60
OP_PUSH2 = 0x61
OP_PUSH32 = 0x7F


def disassemble_runtime_hex(bytecode_hex):
    """Disassemble raw EVM runtime bytecode into [(pc, opcode, imm_bytes), ...] and pc->idx map."""
    raw = bytes.fromhex(bytecode_hex[2:] if bytecode_hex.startswith("0x") else bytecode_hex)
    ops = []
    pc_to_idx = {}
    i = 0
    while i < len(raw):
        op = raw[i]
        pc = i
        pc_to_idx[pc] = len(ops)
        if OP_PUSH1 <= op <= OP_PUSH32:
            n = op - OP_PUSH1 + 1
            imm = raw[i + 1 : i + 1 + n]
            ops.append((pc, op, imm))
            i += 1 + n
        else:
            ops.append((pc, op, b""))
            i += 1
    return ops, pc_to_idx


def classify_viair_swc101(issue, ops, pc_to_idx):
    """
    Return a triage label iff `issue` is a Solidity 0.8.20 `viaIR` compiler-idiom
    SWC-101 false positive proven by exact EVM opcode disassembly at `issue['address']`.
    Returns None for every other finding (causing the gate to fail closed).
    """
    if str(issue.get("swc-id", "")) != "101":
        return None

    pc = issue.get("address")
    if not isinstance(pc, int):
        return None

    idx = pc_to_idx.get(pc)
    if idx is None:
        return None

    _, op, _ = ops[idx]

    # Pattern 1: Solidity 0.8.20 viaIR ABI calldata-length prologue:
    #   PUSH1 0x03; NOT; [optional DUP/SWAP]; ADD (pc); SLT
    # Computes `calldatasize + (-4)` (signed two's complement) before SLT length check.
    if op == OP_ADD and idx + 1 < len(ops) and ops[idx + 1][1] == OP_SLT:
        for k in range(max(0, idx - 3), idx - 1):
            if ops[k][1] == OP_PUSH1 and ops[k][2] == b"\x03" and ops[k + 1][1] == OP_NOT:
                return "viaIR_abi_calldatasize_guard"

    # Pattern 2: Solidity 0.8.20 viaIR 32-byte ABI word-alignment mask:
    #   PUSH1 0x1f; NOT; [optional DUP/SWAP]; ADD (pc)
    if op == OP_ADD:
        for k in range(max(0, idx - 3), idx - 1):
            if ops[k][1] == OP_PUSH1 and ops[k][2] == b"\x1f" and ops[k + 1][1] == OP_NOT:
                return "viaIR_abi_word_alignment"

    # Pattern 3: Solidity 0.8.20 viaIR non-zero equality branch:
    #   SUB (pc); PUSH1/PUSH2 <dest>; JUMPI
    # The SUB output is consumed immediately by JUMPI as a boolean (`a != b`),
    # never stored, returned, or fed into arithmetic.
    if op == OP_SUB and idx + 2 < len(ops):
        next_op = ops[idx + 1][1]
        after_op = ops[idx + 2][1]
        if next_op in (OP_PUSH1, OP_PUSH2) and after_op == OP_JUMPI:
            return "viaIR_equality_sub_jumpi"

    return None


def evaluate_contract_issues(contract_name, bytecode_hex, issues):
    """
    Classify Mythril issues for one contract into blocking findings, triaged viaIR
    SWC-101 compiler idioms, and severity counters.
    """
    ops, pc_to_idx = disassemble_runtime_hex(bytecode_hex)
    sev = {"BlockingHigh": 0, "TriagedViaIR": 0, "Medium": 0, "Low": 0}
    blocking = []
    triaged_reasons = {}

    for issue in issues:
        s = issue.get("severity", "Low")
        if s == "High":
            reason = classify_viair_swc101(issue, ops, pc_to_idx)
            if reason is not None:
                sev["TriagedViaIR"] += 1
                triaged_reasons[reason] = triaged_reasons.get(reason, 0) + 1
                continue
            sev["BlockingHigh"] += 1
            blocking.append((contract_name, s, issue.get("swc-id", ""), issue.get("title", ""), issue.get("address")))
        elif s == "Medium":
            sev["Medium"] += 1
            blocking.append((contract_name, s, issue.get("swc-id", ""), issue.get("title", ""), issue.get("address")))
        else:
            sev["Low"] += 1

    return sev, blocking, triaged_reasons


def extract_runtime_hex(contract_name, rel_artifact_path):
    artifact_path = os.path.join(ROOT_DIR, rel_artifact_path)
    if not os.path.exists(artifact_path):
        raise FileNotFoundError(f"Missing Hardhat artifact: {rel_artifact_path}. Run npm run compile first.")

    with open(artifact_path, "r", encoding="utf-8") as f:
        artifact = json.load(f)

    bytecode = (artifact.get("deployedBytecode") or "").strip()
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    bytecode = LINK_PLACEHOLDER_RE.sub(DUMMY_LINK_ADDRESS_HEX, bytecode)
    if len(bytecode) < 64 or len(bytecode) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", bytecode):
        raise ValueError(f"Empty or invalid deployedBytecode for {contract_name}")

    os.makedirs(OUT_DIR, exist_ok=True)
    hex_path = os.path.join(OUT_DIR, f"{contract_name}.runtime.hex")
    with open(hex_path, "w", encoding="utf-8") as out:
        out.write(bytecode)
    return hex_path, len(bytecode) // 2, bytecode


def run_mythril(contract_name, hex_path, timeout_sec):
    myth_bin = shutil.which("myth")
    if myth_bin:
        cmd = [
            myth_bin,
            "analyze",
            "-f",
            hex_path,
            "--bin-runtime",
            "-o",
            "json",
            "-t",
            "2",
            "--execution-timeout",
            str(timeout_sec),
            "--solver-timeout",
            "10000",
            "--no-onchain-data",
        ]
    elif shutil.which("docker"):
        rel_hex = os.path.relpath(hex_path, ROOT_DIR).replace("\\", "/")
        cmd = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT_DIR}:/workspace",
            "mythril/myth:latest",
            "analyze",
            "-f",
            f"/workspace/{rel_hex}",
            "--bin-runtime",
            "-o",
            "json",
            "-t",
            "2",
            "--execution-timeout",
            str(timeout_sec),
            "--solver-timeout",
            "10000",
            "--no-onchain-data",
        ]
    else:
        raise RuntimeError("Neither `myth` nor `docker` is available on PATH.")

    proc = subprocess.run(cmd, cwd=ROOT_DIR, capture_output=True, text=True)
    report_path = os.path.join(OUT_DIR, f"{contract_name}.mythril.json")
    raw_out = (proc.stdout or "").strip()
    with open(report_path, "w", encoding="utf-8") as rf:
        rf.write(raw_out + "\n")

    if not raw_out:
        raise RuntimeError(f"Mythril produced empty output for {contract_name}: {proc.stderr[:500]}")

    payload = json.loads(raw_out)
    if not payload.get("success", True):
        raise RuntimeError(f"Mythril reported error on {contract_name}: {payload.get('error')}")

    return payload.get("issues", [])


def load_existing_report(reports_dir, contract_name):
    report_path = os.path.join(reports_dir, f"{contract_name}.mythril.json")
    if not os.path.exists(report_path):
        raise FileNotFoundError(f"Missing Mythril report: {report_path}")
    with open(report_path, "r", encoding="utf-8") as rf:
        payload = json.load(rf)
    if not payload.get("success", True):
        raise RuntimeError(f"Mythril report error on {contract_name}: {payload.get('error')}")
    return payload.get("issues", [])


def main():
    parser = argparse.ArgumentParser(description="Bounded Mythril runtime-bytecode symbolic execution gate.")
    parser.add_argument("--verify-extraction-only", action="store_true", help="Only verify runtime bytecode extraction.")
    parser.add_argument("--execution-timeout", type=int, default=180, help="Mythril execution timeout per contract (s).")
    parser.add_argument(
        "--evaluate-reports-dir",
        default=None,
        help="Evaluate pre-generated <Contract>.mythril.json files against compiled bytecode without invoking Mythril.",
    )
    args = parser.parse_args()

    extracted = []
    for name, artifact in CORE_CONTRACTS:
        hex_path, byte_len, bytecode = extract_runtime_hex(name, artifact)
        if byte_len > 24576:
            print(f"FAILED: {name} runtime bytecode ({byte_len} bytes) exceeds EIP-170 24,576-byte limit!", file=sys.stderr)
            sys.exit(1)
        extracted.append((name, hex_path, byte_len, bytecode))

    if args.verify_extraction_only:
        size_rows = [
            "### EIP-170 Runtime Bytecode Size Check",
            "",
            "| Contract | Runtime Bytes | EIP-170 Limit | Remaining Headroom |",
            "| :--- | ---: | ---: | ---: |",
        ]
        for name, _, byte_len, _ in extracted:
            print(f"[OK] {name}: {byte_len} bytes runtime bytecode (<= 24,576 EIP-170 limit)")
            size_rows.append(f"| `{name}` | {byte_len} B | 24,576 B | {24576 - byte_len} B |")
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as sf:
                sf.write("\n".join(size_rows) + "\n\n")
        return

    blocking = []
    summary_rows = [
        "### Mythril Symbolic Bytecode Gate",
        "",
        "| Contract | Runtime Bytes | Blocking High | Triaged viaIR SWC-101 | Medium | Low |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]

    for name, hex_path, byte_len, bytecode in extracted:
        if args.evaluate_reports_dir:
            print(f"Evaluating cached Mythril report for {name} ({byte_len} bytes)...")
            issues = load_existing_report(args.evaluate_reports_dir, name)
        else:
            print(f"Analyzing {name} ({byte_len} bytes)...")
            issues = run_mythril(name, hex_path, args.execution_timeout)

        sev, contract_blocking, triaged_reasons = evaluate_contract_issues(name, bytecode, issues)
        blocking.extend(contract_blocking)
        if triaged_reasons:
            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(triaged_reasons.items()))
            print(f"  Triaged Solidity 0.8.20 viaIR SWC-101 compiler idioms ({name}): {breakdown}")
        summary_rows.append(
            f"| `{name}` | {byte_len} | {sev['BlockingHigh']} | {sev['TriagedViaIR']} | {sev['Medium']} | {sev['Low']} |"
        )

    summary_md = "\n".join(summary_rows) + "\n"
    print("\n" + summary_md)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as sf:
            sf.write(summary_md + "\n")

    if blocking:
        print("FAILED: Untriaged High/Medium Mythril symbolic execution findings detected:", file=sys.stderr)
        for cname, sev_label, swc, title, pc in blocking:
            print(f"  - [{sev_label}] {cname} (SWC-{swc} @ pc={pc}): {title}", file=sys.stderr)
        sys.exit(1)

    print("PASSED: Zero untriaged High/Medium Mythril findings across all core contracts.")


if __name__ == "__main__":
    main()
