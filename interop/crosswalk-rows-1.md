# crosswalk-rows/1 — row schema for pinned-fixture verifier joins

Draft for public comment — 2026-12-23 — Paymnts (nmatt1). CC-BY-4.0.

Rows in a multi-implementation conformance join currently carry one verdict
word per column. That flattens two distinct facts into apparent divergence:
what the evidence establishes about the artifact, and who the finding is
attributed to. This schema separates them so equivalent verdicts join as
equal.

## Fields

| field | type | meaning |
|---|---|---|
| `fixture` | string | pinned fixture id + SHA-256 of the bundle under test |
| `finding` | enum | normalized finding — what the evidence establishes about the artifact itself |
| `attribution` | enum | who the finding is attributable to |
| `disposition` | enum | normalized column outcome class (mapping table below) |
| `native_verdict` | string | the implementation's own verdict word, preserved verbatim |
| `evidence` | string | recomputable pointer — field path, digest, or event reference a grader can re-check |

## Enums

`finding`: `valid` · `tampered_disclosure` · `duplicate_mandate_redeemed` ·
`missing_signature` · `chain_verification_failed` · `stale_status` ·
`stale_epoch` · `unknown_input` · `budget_exceeded` · `scope_violation`

`attribution`: `signer` (the mandate's signer did this) · `post_signing`
(anyone who handled the mandate after signing could have done this) ·
`issuer` (status list / registry state) · `transport` (fetch/network) ·
`unknown` (evidence insufficient to attribute)

`disposition`: `pass` (artifact accepted) · `fail` (artifact rejected) ·
`hold` (escalated / insufficient evidence / unresolved) · `not_evaluated`

## Vocabulary mapping (existing columns)

| implementation | native word | disposition |
|---|---|---|
| AER-1 | `verified` | pass |
| AER-1 | `violated` | fail |
| AMEP | `unresolved` (I-codes) | hold |
| APAF-1 | `approved` / `declined` / `escalated` | pass / fail / hold |
| holistis | `FAIL: <reason>` | fail |
| any | `not_evaluated` / absent | not_evaluated |

## Worked examples — current divergences that are not disagreements

**s8-altered-amount** (AMEP `unresolved` vs holistis `FAIL`):
`finding: tampered_disclosure` — the disclosure no longer matches the signed
payload. `attribution: post_signing` — anyone handling the mandate after
signing could have altered it; the agent-level `unresolved` and the
bundle-level `FAIL` are the same fact stated at two layers.
`disposition: fail` (bundle) — `native_verdict` preserves each column's word.

**sdk-redeemed-twice (replay rows, 6)**:
`finding: duplicate_mandate_redeemed`, `attribution: signer`,
`disposition: fail` — APAF-1 `declined`, AMEP `violated`, holistis `FAIL`
all join equal; AER-1's `verified` is a genuine divergence, correctly
visible rather than hidden by vocabulary noise.

**expired status list presented** (AP2 #386 lifecycle fixture):
`finding: stale_status`, `attribution: issuer`, `disposition: hold` —
keeps "last known" beside "stale" so a grader sees what was known and why
it is insufficient, instead of collapsing to `unknown`.

## Rules

1. Columns report `native_verdict` verbatim + the mapped fields; graders
   join on `finding`/`attribution`/`disposition`, never on `native_verdict`.
2. `attribution: post_signing` and `attribution: signer` are mutually
   exclusive per row — a row asserting both forks into two rows.
3. `evidence` must name something a third party can recompute; narrative
   strings are not evidence.
4. New `finding` values are added by appending rows to this enum in a new
   schema version — never by overloading an existing value.
