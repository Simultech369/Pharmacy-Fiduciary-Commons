# Owner Architecture Decision Dossier (`D-01` – `D-08`) & Anti-Spam Hardening (`#1` – `#6`)

> [!IMPORTANT]
> **Status: WORK IN PROGRESS (`WIP_OWNER_ITERATING`).**
> These architecture selections capture working owner direction for the Ring-1 / Ring-2 engineering roadmap. They remain under active owner iteration and are **not** a final constitutional ratification. Protected paths (`COMMONS_CONSTITUTION.md`, `server/`, `supabase/`) remain untouched per `LRN-016`.

---

## 1. Summary Ledger of Working Architecture Selections (`D-01` – `D-08`)

| ID | Topic | Working Owner Direction | Ring / Status | Engineering Integration |
| :--- | :--- | :--- | :--- | :--- |
| **`D-01`** | Target L2 & L1 Escape Hatch | **Option A — OP Mainnet (with OP Sepolia rehearsal)** + EOA L1 `OptimismPortal.depositTransaction` escape hatch (~`12h` window) | **Ring 1 (WIP)** | Added `optimismSepolia` (`11155420`) & `optimism` (`10`) in `hardhat.config.js`; raised `MIN_EPOCH_DURATION` to `3 days` (`259,200s`) and `ROOT_PROPOSAL_EXPIRY` to `7 days` (`604,800s`) in `PBMRebateTreasury.sol`; documented runbook in [OP_MAINNET_L1_ESCAPE_HATCH.md](../ops/OP_MAINNET_L1_ESCAPE_HATCH.md). |
| **`D-02`** | Payout Token & Freeze Guard | **`USDC` practical bridge (Ring 1) → Decentralized non-blacklistable (`BOLD`/`LUSD`) primary once liquid** | **Ring 1 (WIP)** | Replaced synchronous `patientFund` `10%` push inside `claim()` / `resolveClaim()` with internal `accruedPatientFund` pull isolation (`withdrawPatientFund()`) so an external issuer freeze on `patientFund` can **never** brick pharmacy claims; `solvencyCheck()` accounts for `accruedPatientFund` with `delta == 0`. |
| **`D-03`** | Pharmacy Anti-Deanonymization | **Hybrid `A + C` (Ring 1) → `Option B` ZK Nullifier Ceremony (Ring 2)** | **Ring 1 / Ring 2** | Ring 1: Co-op Safe aggregation (`--aggregate-by-coop`) + fixed-denomination Merkle tranches (`--tranche-size`) in `tools/merkle/allocations.js`, paired with EIP-712 gas-relayer claims (`claimWithAuthorization` to a fresh `recipient`, supporting EOA and ERC-1271 signers via `TreasuryVerifier`). Ring 2: Full ZK commitment-nullifier pool once community co-ops gather for a multi-party trusted setup ceremony. |
| **`D-04`** | Speculative Draft Contracts | **Extracted to standalone Labs seed (`e607513`)** | **Completed on `main`** | Removed `CooperativeParticipatoryBudgeting.sol`, `ReflexiveFiduciaryManifold.sol`, `test/DraftGovernanceModules.test.js`, and `ORNITH_DRAFT_ROADMAP.md` from active audit scope. |
| **`D-05`** | Dismissed Disputes & Anti-Spam | **Option A + Per-Epoch Dispute Cap & Bond/Credential Gate** | **Ring 1 (WIP)** | Kept `RELEASE_TO_PHARMACY` dual/council-gated; added `disputeUsedInEpoch[epoch][pharmacy]` (closing the `flagExclusion` → `DISMISS` infinite re-spam loop), `configureAntiSpam(...)` refundable bond / trusted-issuer `flagExclusionWithCredential(...)`, and `DisputeResolution.DISMISS_RESTORE_CLAIM` for good-faith normal claims without permitting re-flagging in the same epoch. |
| **`D-06`** | Emergency Cap Reductions vs. Medicine Access | **Capped Partial / Carry-Forward Settlement (`Prototype v1 — Community Adjustable`)** | **Implemented (WIP)** | Never bypass active `dailyVolumeCap`, `hardAbsoluteVolumeCap`, or `exclusionRemediationReserve`; `claimWithAuthorization(..., allowPartial = true)` and `resolveClaim(..., RELEASE_PARTIAL, ...)` pay up to remaining cap room immediately and carry verified remainders to subsequent epochs via `claimCarried(recipient, isExclusion)` (with 180-day `recallStaleCarryForward` safety valve). |
| **`D-07`** | Participatory Budgeting Solvency Priority (`SD-01`–`SD-09`) | **Option A (*Patients First* + Senior-Round/Partial Claims + 90-Day Funded-Window Reclaim Tolling + Causal Top-Up)** | **Implemented (WIP)** | Implemented across all 9 items (`SD-01`–`SD-09`) in `PatientFundParticipatoryBudgeting.sol` per [SOLVENCY_OWNER_DECISION_WORKSHEET.md](../ops/SOLVENCY_OWNER_DECISION_WORKSHEET.md) (`2026-12-02`), subject to refinement after community research and input. |
| **`D-08`** | Audit Phasing & Rehearsal | **Option A — Two-Ring Audit** | **Ring 1 / Ring 2** | Ring 1: `PBMRebateTreasury` + `TreasuryDisputeLib` + `TreasuryVerifier` + `TimelockController` + Dual Safes + OP Sepolia rehearsal. Ring 2: `PatientFundParticipatoryBudgeting` (`D-07` + ZK ceremony `D-03B`) + `PharmacyMutualCredit`. |

---

## 2. Anti-Spam & Griefing Defenses Integrated Across Core Contracts (`#1` – `#6`)

1. **`#1` — `flagExclusion` Re-Spam & Multi-Wallet Sybil Flood (`PBMRebateTreasury`)**:
   - `disputeUsedInEpoch[epoch][pharmacy]` caps each address at 1 dispute per epoch across `flagClaim`, `flagExclusion`, and `flagExclusionWithCredential` (resetting only if council stalls past the 30-day `DISPUTE_TIMEOUT` retraction window).
   - `configureAntiSpam` enables either a refundable ERC-20 anti-spam bond (refunded on `RELEASE_TO_PHARMACY`, `RELEASE_PARTIAL`, or 30-day timeout retraction; slashed to `accruedPatientFund` on `DISMISS`) or zero-bond `flagExclusionWithCredential` signed by a trusted pharmacy-credential issuer.
2. **`#2` — Sanctioned & 1-Wei Dust `depositRebate` Storage Bloat (`PBMRebateTreasury`)**:
   - Rejects `sanctioned[msg.sender]` and amounts below `_minimumDepositAmount`.
   - Sub-threshold dust deposits (`< minimumEpochVolume / 1000`) still credit `distributionPool` / `governanceReserve` and emit `RebateDeposited` (`depositId = type(uint256).max`) without pushing permanent storage slots onto `_rebateDeposits[]`.
3. **`#3` — Unbounded `appealSanction` Log & Event Flood (`PBMRebateTreasury`)**:
   - Caps `reason` at `1..256` bytes (`InvalidAppealReason`) and enforces a single open appeal per sanctioned account (`AppealAlreadyPending`), cleared automatically when council calls `updateSanction`.
4. **`#4` — Participatory Budgeting Proposal & Slot Griefing (`PatientFundParticipatoryBudgeting` — Merged on `main` in `#12`)**:
   - Enforces `MAX_PROJECT_TITLE_LENGTH = 160`, `maxProposalsPerVoter = 5`, `maxProposalsPerRound = 200`, `maxCommunityProjectsPerRound = 40` (leaving council registration headroom up to `MAX_PROJECTS_PER_ROUND = 50`), and rejects `projectSupportThreshold == 0`.
5. **`#5` — Cross-Issuer Voucher ID Front-Running (`PharmacyMutualCredit` — Merged on `main` in `#12`)**:
   - Adds `computeVoucherId(issuer, salt)` and `createSaltedVoucher(salt, recipient, amount, expiry)` so voucher IDs are cryptographically namespaced to `msg.sender`.
6. **`#6` — Batch Expiry Cleanup Poison-Pill Griefing (`PharmacyMutualCredit` — Merged on `main` in `#12`)**:
   - `releaseExpiredVouchersBatch` skips already-released entries idempotently inside multi-item batches while still reverting `VoucherAlreadyReleased` if zero items in the call were newly released.

---

## 3. Relationship to `SOLVENCY_OWNER_DECISION_WORKSHEET.md` (`SD-01` – `SD-09`)

Per owner direction (`2026-12-02`) recorded in [SOLVENCY_OWNER_DECISION_WORKSHEET.md](../ops/SOLVENCY_OWNER_DECISION_WORKSHEET.md):
- **Zero Deferrals (`SD-01` – `SD-09` Implemented in Prototype v1)**: Rather than leaving known council-refund or reclaim-tolling gaps deferred, all 9 solvency items (`SD-01`–`SD-09`) are implemented in `PatientFundParticipatoryBudgeting.sol` as a working v1 baseline with explicit understanding that parameters and priority mechanics remain open to adjustment following community pharmacy and patient-governance research.
