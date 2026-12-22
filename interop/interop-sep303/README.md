# APAF-1 column (paymnts) — ATDRP-0.1 (SEP #303) conformance

`apaf1-column.json` is the APAF-1 result column over the 34
`conformance_cases.json` cases in
agentic-commerce-protocol/agentic-commerce-protocol PR #316
(cases SHA-256 `64c4c59fe55821fc17e11f01d1045807d870986c01dd10faabc98204b6bb4dd2`,
from trucehq's 2026-12-20 patch correcting Section 4.4).

A cold read of `rfcs/rfc.dispute_resolution.md` — an
independent implementation of the dispute-decision policy: the corrected
Section 4.4 per-mandate receipt binding (each receipt's `reference` checked
against the hash of its own closed mandate — `checkout_mandate_hash` /
`payment_mandate_hash`; when the record carries the closed mandate the hash
is recomputed, issuer-signed-JWT / earlier with-disclosures forms
distinguished via `reference_form`), RFC 8785 digest recomputation for
§4.4a, pro-rata adjustment allocation, calendar-day clocks, the five-rule
deterministic decision, and §4.5 determination validity.

Result: 34 of 34 cases agree, including D1e (a record whose receipts
reference `checkout_hash` — the evidence the corrected rule rejects).
Report posted on PR #316, 2026-12-22.

Earlier run: 33 of 33 on the 2026-11-24 case file
(`284db2ec…`, which used one value for every hash field and could not
exercise the corrected binding). That result stands for the earlier file,
as CONFORMANCE.md notes.

## Rerun

    mkdir apaf1-provider && cd apaf1-provider
    curl -sO https://raw.githubusercontent.com/nmatt1/paymnts-trail-head-conformance/main/interop/interop-sep303/provider.py
    curl -sO https://raw.githubusercontent.com/nmatt1/paymnts-trail-head-conformance/main/interop/interop-sep303/dispute_atdrp.py
    cd ..
    DISPUTE_PROVIDER_CMD="python3 apaf1-provider/provider.py" \
      node scripts/run-dispute-conformance.js \
      examples/unreleased/dispute_resolution/conformance_cases.json

`dispute_atdrp.py` is stdlib-only — the evaluator, no service call.
`provider.py` is the stdin→stdout contract for the runner.
