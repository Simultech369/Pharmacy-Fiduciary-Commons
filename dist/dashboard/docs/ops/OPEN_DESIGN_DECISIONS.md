# Open Design Decisions

These choices are intentionally unresolved at this checkpoint. The repository records current behavior without presenting it as final product policy. Future changes should select a model explicitly, document the trust and economic consequences, and add acceptance tests before changing contract behavior.

## Dismissed Disputes And Claim Rights

Current behavior (`D-05` Prototype v1): flagging either dispute path sets `hasClaimed` and `disputeUsedInEpoch[epoch][pharmacy]` (capping each address at 1 dispute per epoch unless retracted after the 30-day `DISPUTE_TIMEOUT`). For proof-backed normal disputes, `COUNCIL_ROLE` can explicitly distinguish final rejection (`DisputeResolution.DISMISS`) from good-faith claim restoration (`DisputeResolution.DISMISS_RESTORE_CLAIM`, restoring `hasClaimed = false` without permitting re-flagging in the same epoch). Exclusion disputes also support configurable anti-spam bonds or zero-bond trusted-issuer credentials (`configureAntiSpam`, `flagExclusionWithCredential`).

Decision still needed: community ratification of bond thresholds, trusted-issuer governance, and appeal UX around `DISMISS` vs. `DISMISS_RESTORE_CLAIM`.

Required evidence: explicit resolution reasons, sanction interaction, UI warnings, and regression tests (`PBMRebateTreasury.security.test.js`, `Ring1AndAntiSpam.test.js`, and Foundry stateful invariants).

## Credential Privacy Identifier

Current behavior: the exact canonical credential hash is signed and emitted as a stable public identifier.

Decision still needed: retain the stable hash for audit and duplicate detection or replace it with a deployment/round-scoped nullifier. The current hash is a correlation handle but is not represented as proof that credential contents are brute-force recoverable.

Required evidence: intended anonymity level, cross-round duplicate policy, credential disclosure workflow, and a reviewed nullifier construction if privacy scope expands. The proposed roadmap for ZK nullifiers is detailed in [IDENTITY_NULLIFIER_DESIGN.md](IDENTITY_NULLIFIER_DESIGN.md).

## Participatory Project Eligibility

Current behavior: council controls project registration and voter eligibility; registered voters determine squared vote-count weights.

Decision still needed: retain council eligibility screening, add an appeal/community nomination process, or move eligibility to another governance mechanism.

Required evidence: fraud-screening requirements, conflicts policy, appeal process, and a clear statement of which decisions are administrative versus community-controlled. Proposed voter eligibility and admission criteria controls are defined in [RATIFICATION_PROCEDURE.md](RATIFICATION_PROCEDURE.md).

## Stale Pool Recovery Liveness

Current behavior: unallocated distribution pool recovery uses `epochStartTimestamp` to enforce the 180-day stale recovery delay. Later deposits still update `lastDepositTimestamp` for metadata, but they do not extend recovery eligibility.

Resolved checkpoint decision: the cheap dust-deposit griefing vector is mitigated by gating stale recovery on the current epoch age rather than the latest deposit timestamp. Recovery still fails when a current root is live or a pending root proposal has not expired.

Current tradeoff now covered by regression tests: a late legitimate unrooted deposit is recoverable once the epoch itself is stale. This favors liveness and anti-griefing over deposit-age protection.

Remaining evidence: expected frequency of legitimate unrooted deposits, participant notice requirements before stale recovery, whether recovery should require a public notice period keyed to `lastDepositTimestamp`, and whether future releases should expose richer recovery status in the dashboard.

## Exclusion Cap Ratchets

Current behavior (`D-06` Prototype v1 — open for community research `DEC-003`): root-exclusion disputes are checked against active daily and hard caps at flag and resolution time. Under `DisputeResolution.RELEASE_PARTIAL` (and `claimWithAuthorization(..., allowPartial = true)` for root claims), verified payouts settle immediately up to remaining cap/reserve room and carry the remainder forward to subsequent epochs via `claimCarried(recipient, isExclusion)` (with a 180-day `recallStaleCarryForward` safety valve for stale root carry). Full-amount `RELEASE_TO_PHARMACY` still requires full cap/reserve room.

Decision still needed: confirm whether Prototype v1 carry-forward parameters (180-day stale carry delay, per-epoch cap sharing between fresh claims and carried remainders) match community pharmacy co-op expectations prior to Ring-1 audit freeze.

Required evidence: operator playbooks for cap reductions (`docs/ops/OPERATIONAL_RUNBOOK.md` §10), participant notice before recalling stale carry, and portability export reconciliation for partial/carried settlements.

## Hosted Provider, Auth, And Form Intake Boundaries

Current behavior: this public repository is local/testnet oriented and holds `server/` and `supabase/` frozen per `LRN-016` while decoupled backend prototyping lives in private `PBMRebateTreasuryBackend`. No production database, hosted auth provider, or public intake API is deployed. Deployment scripts consume environment variables, and `scripts/check-readiness.js` fails when a project-root `.env` file exists.

Decision still needed: choose whether production public surfaces use Cloudflare, Supabase, Firebase, Clerk, a Bolin/IODR-style identity provider, a self-hosted stack, or a narrower static-dashboard-only approach. No provider should be treated as safe by brand alone; the decision must specify who can read logs, secrets, metadata, hosted submissions, identity events, and support/admin records.

Required evidence: provider threat model, secret classification, database/RLS or Firebase Security Rules tests, Clerk/auth webhook validation plan if used, public-form abuse controls, hidden-field tamper tests, preview-deployment isolation, incident response plan for leaked keys, and a privacy review proving no patient, credential, pharmacy, vote, export, or support-form data is exposed beyond the intended trust boundary.
