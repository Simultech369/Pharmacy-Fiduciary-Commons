# Ring-1 & Solvency Prototype v1 Handoff (`D-01` – `D-08`, `SD-01` – `SD-09`, Anti-Spam `#1` – `#6`)

> **Status: PROTOTYPE v1 IMPLEMENTED (`WIP_COMMUNITY_ADJUSTABLE`).** All owner working architecture selections (`D-01` – `D-08`) and all nine solvency worksheet selections (`SD-01` – `SD-09`) are implemented and verified in prototype v1, with the explicit understanding that parameters and prototype mechanics remain adjustable following community co-op and patient-advocate research. `COMMONS_CONSTITUTION.md`, `server/`, and `supabase/` remain strictly untouched (`LRN-016`).

Last updated: `2026-12-03` (`[live verification just run]`).

---

## 1. Current State Matrix

| Slice | Location | Status |
| :--- | :--- | :--- |
| CI / Foundry / `D-04` extraction (`e607513`, `edfe649`, `78c14bc`) | `main` | Merged & green (`[committed HEAD]`). |
| Anti-Spam `#4` (`PatientFundParticipatoryBudgeting`), `#5`/`#6` (`PharmacyMutualCredit`), `D-01` OP network config (`926a377`) | `main` (PR `#12`) | Merged & green (`[committed HEAD]`, Actions run `46056195255`). |
| Ring-1 `PBMRebateTreasury` (`D-01` 3d/7d + L1 runbook, `D-02` `accruedPatientFund` pull isolation, `D-03` EIP-712 gas-relayer + `allocations.js` tranches/co-ops, `D-05` + Anti-Spam `#1`–`#3`, `D-06` capped partial / carry-forward settlement) | PR to `main` | **Implemented & verified (`24,302 B <= 24,576 B`, `TreasuryVerifier = 2,286 B`, Slither `0` untriaged High/Medium)** (`[live verification just run]`). |
| `D-07` / `DEC-001` Solvency Hardening (`SD-01` – `SD-09` in `PatientFundParticipatoryBudgeting`) | PR to `main` | **All 9 worksheet items implemented & verified (`23,090 B <= 24,576 B`, Slither `0` untriaged High/Medium, unit + Foundry stateful invariants passing)** (`[live verification just run]`). |

---

## 2. Key Technical Resolutions

1. **`Stack too deep` & `EIP-170` Bytecode Compliance (`<= 24,576` bytes)**:
   - Extracted `struct ClaimAuth` to file scope in [TreasuryVerifier.sol](../../contracts/libraries/TreasuryVerifier.sol) (`2,286 B`), keeping it strictly stateless (`pure`/`view` EIP-712 + ERC-1271 + MerkleProof) so 100% of storage and token custody stay inside [PBMRebateTreasury.sol](../../contracts/PBMRebateTreasury.sol) (`24,302 B`).
   - Replaced OpenZeppelin's `Strings.toHexString`-heavy `AccessControlEnumerable` with [CompactAccessControlEnumerable.sol](../../contracts/libraries/CompactAccessControlEnumerable.sol), consolidated `_advanceEpoch`, and enabled `viaIR: true` (`runs: 1`, `evmVersion: "paris"`, `networks.hardhat.hardfork: "merge"`).
2. **`D-07` / `SD-01` – `SD-09` *Patients First* Solvency Hardening ([PatientFundParticipatoryBudgeting.sol](../../contracts/PatientFundParticipatoryBudgeting.sol))**:
   - **Senior Priority & Partial Claims (`SD-01`)**: Added `roundUnclaimedTotal`, `seniorUnclaimedRound` (`SeniorRoundClaimsPending` blocks newer rounds from draining scarce liquidity ahead of earlier unpaid rounds), and `claimMatchSharePartial(roundId, projectId)`.
   - **Council Refund Subordination & Fiduciary Isolation (`SD-02`, `SD-03`, `SD-09`)**: Zero-vote and rounding-dust council refunds are strictly junior (`subordinatedCouncilRefund`) behind `totalUnclaimedShares + recycledMatchingPool`. Passive `token.transfer` inflows and default 2-arg `topUpSolvency(amount, roundId)` calls (`fundSubordinated = false`) never unlock `claimableSubordinatedRefund`; only explicit opt-in `topUpSolvency(amount, roundId, true)` excess above 100% of senior patient obligations unlocks `claimSubordinatedCouncilRefund()`.
   - **Reclaim Tolling (`SD-04`)**: `reclaimUnclaimedMatchShare` reverts `ReclaimTolledWhileInsolvent` when underbacked and measures the 90-day grace window from `max(r.finalizedAt, lastFullSolvencyTimestamp)` (where `lastFullSolvencyTimestamp` is intentionally global across rounds in patients' favor).
   - **Ceiling, Telemetry & Detailed Preview (`SD-05` – `SD-08`)**: Added `maxShortfallForNewRound` + `UnderbackedRoundStarted`, `totalObservedShortfall()`, `roundObservedShortfallIncrease(roundId)`, `ShortfallObserved`, causal `ShortfallReduced(..., causalTopUp)`, and `previewFinalizeDetailed(roundId)`.
3. **Slither & 30-Day Timeout Liveness**:
   - Plain `== 0` guards restored in `PatientFundParticipatoryBudgeting.sol` and explicitly triaged in [SCANNER_TRIAGE.md](../ops/SCANNER_TRIAGE.md) (`0` untriaged High/Medium findings).
   - Reset `disputeUsedInEpoch[epoch][pharmacy] = false` inside 30-day `retractClaimDispute` while keeping `disputeUsedInEpoch == true` on Council `DISMISS` / `DISMISS_RESTORE_CLAIM`.

---

## 3. Next Horizon (Post-Merge & Community Research)

1. **Community Co-op & Patient-Advocate Feedback (`DEC-003` / `DEC-001`)**:
   - Gather co-op and patient-advocate input on prototype v1 defaults (`D-01` – `D-08`, `SD-01` – `SD-09`) before constitutional ratification.
2. **Ring-1 OP Sepolia Public Rehearsal (`D-08`)**:
   - Execute the scripted multi-Safe + Timelock + Guardian + L1 escape-hatch rehearsal on OP Sepolia and publish verifiable transaction receipts prior to Ring-1 external audit.
