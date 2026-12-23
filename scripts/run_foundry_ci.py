#!/usr/bin/env python3
"""
Foundry stateful invariant & ghost-counter CI runner for Pharmacy Fiduciary Commons.

Runs `forge test --match-path "test/foundry/*.t.sol" -vv`, writes the full output
artifact to `cache/foundry-invariants-report.txt`, parses suite results and selector
call tables into `cache/FOUNDRY_SUMMARY.md` (and appends to `GITHUB_STEP_SUMMARY`
when set), and fails closed on any non-zero exit or zero executed suites.
"""

import os
import re
import shutil
import subprocess
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_TXT = os.path.join(ROOT_DIR, "cache", "foundry-invariants-report.txt")
SUMMARY_MD = os.path.join(ROOT_DIR, "cache", "FOUNDRY_SUMMARY.md")


def find_forge():
    env_bin = os.environ.get("FORGE_BIN")
    if env_bin and os.path.exists(env_bin):
        return env_bin
    which_bin = shutil.which("forge") or shutil.which("forge.exe")
    if which_bin:
        return which_bin
    home_candidate = os.path.expanduser("~/.foundry/bin/forge")
    if os.path.exists(home_candidate):
        return home_candidate
    return None


def main():
    forge_bin = find_forge()
    if not forge_bin:
        print("ERROR: `forge` binary not found on PATH (or FORGE_BIN).", file=sys.stderr)
        sys.exit(1)

    cmd = [forge_bin, "test", "--match-path", "test/foundry/*.t.sol", "-vv"]
    solc_override = os.environ.get("FOUNDRY_SOLC_PATH")
    if solc_override and os.path.exists(solc_override):
        cmd.extend(["--use", solc_override])

    print(f"Running Foundry invariant gate: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=ROOT_DIR, capture_output=True, text=True)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    print(combined)

    os.makedirs(os.path.dirname(REPORT_TXT), exist_ok=True)
    with open(REPORT_TXT, "w", encoding="utf-8") as rf:
        rf.write(combined)

    invariant_summaries = re.findall(
        r"^\s*([A-Za-z0-9_]+)\s+invariants\s+\(runs:\s*(\d+),\s*calls:\s*(\d+),\s*reverts:\s*(\d+)\)",
        combined,
        flags=re.MULTILINE,
    )
    pass_tests = re.findall(r"^\[PASS\]\s+([^\n(]+(?:\([^)]*\))?)", combined, flags=re.MULTILINE)

    md_lines = [
        "### Foundry Stateful Invariants & Ghost-Counter Summary",
        "",
    ]

    if invariant_summaries:
        md_lines.extend(
            [
                "| Suite | Runs | Total Handler Calls | Uncaught Reverts |",
                "| :--- | ---: | ---: | ---: |",
            ]
        )
        for suite_name, runs, calls, reverts in invariant_summaries:
            md_lines.append(f"| `{suite_name}` | {runs} | {calls} | {reverts} |")
        md_lines.append("")

    md_lines.append(f"Total `[PASS]` assertions recorded: **{len(pass_tests)}**")
    md = "\n".join(md_lines) + "\n"

    with open(SUMMARY_MD, "w", encoding="utf-8") as sf:
        sf.write(md)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as gsf:
            gsf.write(md + "\n")

    if proc.returncode != 0:
        print(f"FAILED: Foundry invariant suite exited with status {proc.returncode}.", file=sys.stderr)
        sys.exit(proc.returncode)

    if not invariant_summaries:
        print("FAILED: Zero Foundry invariant suites detected in output.", file=sys.stderr)
        sys.exit(1)

    print("PASSED: All Foundry stateful invariants and ghost-counter checks succeeded.")


if __name__ == "__main__":
    main()
