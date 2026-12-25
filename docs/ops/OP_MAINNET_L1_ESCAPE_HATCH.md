# OP Mainnet & OP Sepolia L1 Escape Hatch Runbook (`D-01` / `D-08`)

> **Status: WORK IN PROGRESS (`WIP_OWNER_ITERATING`).** Operational runbook for Ring-1 L2 deployment rehearsal (`D-01`, `D-08`). Do not execute mainnet transactions without completing the L3 owner gate and external Ring-1 audit.

---

## 1. Threat Model & Why Timing Constants Were Raised (`D-01`)

On OP Stack chains (**OP Mainnet**, Chain ID `10`, and **OP Sepolia**, Chain ID `11155420`), a single sequencer orders L2 blocks in normal operation. If the L2 sequencer censors governance or pharmacy transactions—or experiences extended downtime—users and governance operators can force-include L2 transactions directly from Ethereum L1 via `OptimismPortal.depositTransaction(...)` (typically finalizing within the ~`12h` sequencer window).

To ensure L1 force-inclusion always has a comfortable human + multisig response margin:
- `MIN_EPOCH_DURATION` in `PBMRebateTreasury.sol` is set to **`3 days` (`259,200s`)** (`6x` the ~`12h` L1 force-inclusion window).
- `ROOT_PROPOSAL_EXPIRY` in `PBMRebateTreasury.sol` is set to **`7 days` (`604,800s`)** so a censored `confirmRoot` or guardian `pause()` can be force-included from L1 well before proposal expiry.

---

## 2. Critical Safe / EOA Constraint for L1 Force-Inclusion

> [!CAUTION]
> **Address Aliasing Warning (`AddressAliasHelper.applyL1ToL2Alias`)**:
> When an **L1 smart contract** (such as an L1 Gnosis Safe) calls `OptimismPortal.depositTransaction`, the L2 `msg.sender` is **aliased** (`address + 0x1111000000000000000000000000000000001111`), which will **NOT** match an unaliased L2 Safe address unless L1/L2 roles were specifically configured for the alias.
> By contrast, when an **L1 EOA** calls `OptimismPortal.depositTransaction` with `_isCreation = false`, `msg.sender` on L2 is preserved **unaliased** (`L1 EOA == L2 EOA`).

### Required Ring-1 Custody Topology on OP Mainnet / OP Sepolia
1. **Guardian (`GUARDIAN_ROLE`)**: Hold in a dedicated hardware-backed **EOA** (or an L2 Safe whose threshold owners are hardware-backed EOAs capable of signing on L1 to execute `Safe.execTransaction` via `OptimismPortal.depositTransaction`!). Because `Safe.execTransaction` verifies owner ECDSA signatures internally rather than relying on `msg.sender`, **any L1 EOA** can submit a fully signed L2 Safe `execTransaction(...)` payload to `OptimismPortal.depositTransaction(to = l2SafeAddress, value = 0, gasLimit = ..., isCreation = false, data = encodedExecTransaction)` and execute L2 Council / Confirmer / Timelock actions unimpeded by L1->L2 contract address aliasing!
2. **Pharmacy Claims (`D-03` + `D-01`)**: A censored pharmacy signs a `ClaimAuthorization` (EIP-712) or calls `OptimismPortal.depositTransaction` directly from an L1 EOA (`to = l2TreasuryAddress`, `data = abi.encodeCall(PBMRebateTreasury.claimWithAuthorization, ...)`), routing net payout to a fresh `recipient`.

---

## 3. Canonical L1 -> L2 Force-Inclusion Procedure

### Official Portal Addresses
- **OP Sepolia (`L1 Sepolia -> L2 11155420`)**: Verify current `OptimismPortalProxy` via Superchain Registry (`https://github.com/ethereum-optimism/superchain-registry`) before rehearsal.
- **OP Mainnet (`L1 Ethereum -> L2 10`)**: `0xbEb5Fc579115071764c7423A4f12eDde41f106Ed` (always cross-verify against the Superchain Registry at execution time).

### Step-by-Step Emergency Pause or L2 Safe Execution via L1 EOA
1. **Construct L2 Calldata Offline**:
   - Direct EOA Guardian Pause:
     `DATA = cast calldata "pause()"` (`0x8456cb59`) targeting `TO = <L2_TREASURY_ADDRESS>`.
   - L2 Safe (`Council` / `RootConfirmer`) Action:
     Collect `M-of-N` EIP-712 Safe signatures offline for the target L2 Safe transaction and ABI-encode `Safe.execTransaction(...)` as `DATA`, with `TO = <L2_SAFE_ADDRESS>`.
2. **Submit on L1 via `OptimismPortal.depositTransaction`**:
   ```bash
   cast send <L1_OPTIMISM_PORTAL_PROXY> \
     "depositTransaction(address,uint256,uint64,bool,bytes)" \
     <TO> \
     0 \
     500000 \
     false \
     <DATA> \
     --rpc-url "$SEPOLIA_RPC_URL" \
     --ledger
   ```
3. **Verify L2 Inclusion & State**:
   - Monitor the `TransactionDeposited` event on L1 and verify `paused() == true` (or Safe nonce increment + `solvencyCheck()`) on L2 via an independent L2 full-node RPC.

---

## 4. OP Sepolia Rehearsal Gate (`D-08` Pre-Audit Checklist)

Before freezing Ring-1 audit commit SHA:
- [ ] Deploy `PBMRebateTreasury` (with deploy-time linked `TreasuryDisputeLib` and constructor-bound `TreasuryVerifier`) + `TimelockController` to `optimismSepolia`.
- [ ] Verify contracts via `npx hardhat verify --network optimismSepolia ...`.
- [ ] Run `node scripts/audit-deployment.js` against `optimismSepolia` and confirm role separation (`COUNCIL_ROLE`, `ROOT_CONFIRMER_ROLE`, `EXECUTOR_ROLE`, `GUARDIAN_ROLE`).
- [ ] Execute a live L1 Sepolia -> L2 OP Sepolia `OptimismPortal.depositTransaction` drill:
  1. Force-include a Guardian `pause()` from L1 Sepolia EOA.
  2. Force-include a signed L2 Council Safe `execTransaction` (`unpause()`) from an L1 Sepolia EOA.
  3. Force-include a pharmacy `claimWithAuthorization` to a fresh recipient address and flush `withdrawPatientFund()`.
- [ ] Archive L1 and L2 transaction hashes in deployment rehearsal evidence.
