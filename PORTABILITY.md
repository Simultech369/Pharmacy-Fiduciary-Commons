# PORTABILITY.md
Data portability specifications and export schemas for the Pharmacy Fiduciary Commons.

---

## 1. Overview
To prevent lock-in and support participant exit rights, any pharmacy, patient, or advocate participating in the commons must be able to export their full ledger records in a structured, machine-readable format.

The primary export format is JSON. Exports include chain, contract, block, transaction, event-log, Merkle-root, and pinned-block solvency provenance. Multi-epoch exports accept comma-separated Merkle allocation files via `--merkle <epoch1.json,epoch2.json>` and match each file to its on-chain `epochMerkleRoot(epoch)`. Offline verification checks structure and Merkle mathematics; authoritative provenance verification requires `scripts/verify-export.js --rpc <url>` against the intended chain.

---

## 2. Machine-Readable Export Schema (JSON)

An export payload contains four required top-level arrays (`claims`, `merkle_proofs`, `votes`, and `receipts`), chain provenance (`chain`), and an optional pinned-block `solvencySnapshot` captured at `--to-block`.

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "PharmacyCommonsExportPayload",
  "type": "object",
  "properties": {
    "schema_version": {
      "type": "string",
      "description": "Version of the portability export schema (e.g. '1.1.0')"
    },
    "is_partial": {
      "type": "boolean",
      "description": "True if the export was generated with missing/partial RPC data"
    },
    "warnings": {
      "type": "array",
      "items": { "type": "string" },
      "description": "Sanitized query failure warning messages"
    },
    "exporter": {
      "type": "string",
      "description": "Ethereum address of the participant requesting the export"
    },
    "exported_at": {
      "type": "string",
      "format": "date-time"
    },
    "chain": {
      "type": "object",
      "properties": {
        "chainId": { "type": "string" },
        "treasuryAddress": { "type": "string" },
        "participatoryBudgetingAddress": { "type": "string" }
      },
      "required": ["chainId", "treasuryAddress", "participatoryBudgetingAddress"]
    },
    "solvencySnapshot": {
      "type": "object",
      "description": "Optional pinned-block Ring-1 Treasury and Participatory Budgeting solvency snapshot captured at --to-block and reconciled by verify-export.js --rpc.",
      "properties": {
        "snapshotBlockNumber": { "type": "integer" },
        "treasury": {
          "type": "object",
          "properties": {
            "accruedPatientFund": { "type": "string" },
            "totalBonds": { "type": "string" },
            "totalCarried": { "type": "string" },
            "carriedRoot": { "type": "string" },
            "carriedExclusion": { "type": "string" },
            "isSolvent": { "type": "boolean" },
            "solvencyDelta": { "type": "string" }
          }
        },
        "participatoryBudgeting": {
          "type": "object",
          "properties": {
            "subordinatedCouncilRefund": { "type": "string" },
            "claimableSubordinatedRefund": { "type": "string" },
            "currentSolvencyShortfall": { "type": "string" },
            "totalDebt": { "type": "string" },
            "requiredSolvencyBalance": { "type": "string" },
            "totalUnclaimedShares": { "type": "string" },
            "recycledMatchingPool": { "type": "string" }
          }
        }
      },
      "required": ["snapshotBlockNumber", "treasury", "participatoryBudgeting"]
    },
    "claims": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "claimId": { "type": "string" },
          "pharmacyAddress": { "type": "string" },
          "syntheticDemoFields": {
            "type": "object",
            "description": "Demo-only clinical placeholders. These are not provenance-backed patient records.",
            "properties": {
              "patientId": { "type": "string" },
              "ndc": { "type": "string" },
              "quantity": { "type": "integer" },
              "metadataProvenance": { "type": "string", "enum": ["synthetic-placeholder"] }
            },
            "required": ["patientId", "ndc", "quantity", "metadataProvenance"]
          },
          "claimedAt": { "type": "string", "format": "date-time" },
          "status": { "type": "string", "enum": ["submitted", "partial", "flagged", "resolved"] },
          "transactionHash": { "type": "string" }
        },
        "required": ["claimId", "pharmacyAddress", "syntheticDemoFields", "claimedAt", "status"]
      }
    },
    "merkle_proofs": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "claimRoot": { "type": "string" },
          "proof": {
            "type": "array",
            "items": { "type": "string" }
          },
          "leafIndex": { "type": "integer" },
          "pharmacy": { "type": "string" },
          "grossAmount": { "type": "string" },
          "eligibleCap": { "type": "string" },
          "blockNumber": { "type": "integer" }
        },
        "required": ["claimRoot", "proof", "leafIndex", "blockNumber"]
      }
    },
    "votes": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "voter": { "type": "string" },
          "project": { "type": "string" },
          "weight": { "type": "string" },
          "signature": { "type": "string" },
          "epoch": { "type": "integer" }
        },
        "required": ["voter", "project", "weight", "signature", "epoch"]
      }
    },
    "receipts": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "receiptId": { "type": "string" },
          "hash": { "type": "string" },
          "signature": { "type": "string" },
          "chainId": { "type": "string" },
          "contractAddress": { "type": "string" },
          "blockNumber": { "type": "integer" },
          "blockHash": { "type": "string" },
          "logIndex": { "type": "integer" },
          "details": {
            "type": "object",
            "description": "Decoded on-chain event payload. Supported details.type values: Claimed (with optional carriedGross when partial), PartialSettlementRecorded, CarriedSettlementPaid, ClaimFlagged, ExclusionClaimFlagged, ClaimResolved, ClaimDisputeRetracted, and VoteCast."
          }
        },
        "required": ["receiptId", "hash", "signature"]
      }
    }
  },
  "required": ["schema_version", "is_partial", "warnings", "exporter", "exported_at", "claims", "merkle_proofs", "votes", "receipts"]
}
```

Version `1.1.0` completeness metadata is required. Verifiers fail closed when
`schema_version`, `is_partial`, or `warnings` is absent or malformed. Legacy
payloads must be migrated before verification so omitting metadata cannot make a
partial export appear complete. When `solvencySnapshot` is present, live RPC
verification (`verify-export.js --rpc`) reconciles both Treasury and
Participatory Budgeting state at `snapshotBlockNumber` and fails closed on any
mismatch.
