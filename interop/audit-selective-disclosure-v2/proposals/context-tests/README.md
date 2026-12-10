# Proposed context tests for revision 2 (not run)

**Status: proposal for agreement. Nothing here has been run.** No reader,
including `runs/stafordtituss-reader/reader.py`, has been run on these
cases. The expected findings are declared so they can be agreed before
anyone runs anything.

Both controls were proposed by Mikhail Sergeev: a relying context in which
the observer's assertion of the link has no accepted standing, and one with
an explicit independence requirement whose basis is absent. As he put it,
they "would need declared context inputs and agreed expectations before a
new run". This folder drafts both.

Nothing in the corpus, the 20 published cases, the nine edge cases or any
reader changes.

## What a context test is

A context test changes only the declared relying context, never the
evidence. Both cases reuse the six signed files of `deployment/limited` byte
for byte, by reference (`evidence.json` pins the archive, the commit and
each file's SHA-256). The only new input is a `relying-context.json` per
case.

`baseline-context.json` writes out the context the v2 README already
assumes: the approver is relied on for the approved value, and the observer
for the observation and the claimed association. Under it,
`deployment/limited` gives `matches_approval`, as pinned. Each case changes
one thing in it, listed in its `changes_from_baseline`.

`deployment/limited` is the base rather than `full` so that the corpus's
`context.txt` (withheld unrelated context) does not appear beside the new,
unrelated meaning of "context".

```
proposals/context-tests/
  baseline-context.json
  expected.json        proposed findings, per dimension
  rationale.json       one paragraph per case
  cases/context/observer-standing-not-accepted/{relying-context.json, evidence.json}
  cases/context/independence-basis-absent/{relying-context.json, evidence.json}
```

## Proposed findings

The report keeps four questions apart: a signature check, whether the
binding's digests match the pair, whether the relation is established in
this relying context, and whether the values match. The fields
`relation`, `relation_appraisal`, `value_comparison` and `diagnostics` are
proposed additions to the report contract. The existing fields keep their
v2 meaning.

| | `deployment/limited` (baseline, for comparison) | `context/observer-standing-not-accepted` | `context/independence-basis-absent` |
|---|---|---|---|
| Context change | none | observer's `link_assertion`: `not_accepted` | independence required (observer / approver), `basis`: `null` |
| `signatures` | all `valid` | all `valid` | all `valid` |
| `binding` | `verified` | `verified` | `verified` |
| `relation` | `established` | `not_established` | `not_established` |
| `relation_appraisal` | `performed` | `performed` | `performed` |
| `value_comparison` | `equal` | `not_performed` | `not_performed` |
| `diagnostics` | none | `link_standing_not_accepted` | `independence_basis_absent` |
| `verdict` | `matches_approval` | `indeterminate` | `indeterminate` |

The baseline column's new fields are shown only for contrast. They are not
proposed as changes to the pinned `expected.json`.

Two rules hold for both cases and are not open:

- An absent standing or an absent independence basis never yields
  `matches_approval`.
- With valid signatures and well-formed records it never yields
  `invalid_evidence`. Evidence validity is decided first and the context
  neither rescues nor worsens it: an invalid signature anywhere still gives
  `invalid_evidence` under any context.

## Open choices, to agree

1. **Value comparison when the relation is not established.** Proposed:
   `not_performed`, following the README's order ("compares the two values
   after validating the binding and scope"). Alternative: compare anyway and
   report `equal` for information, with the verdict still `indeterminate`.
2. **Verdict label.** Proposed: the existing `indeterminate`. Alternative: a
   new label that separates "not established in this context" from
   "evidence missing". Both are conservative.
3. **Diagnostic codes.** Proposed: `link_standing_not_accepted` and
   `independence_basis_absent`, as a list in `diagnostics`. To agree: the
   strings, and whether they sit in `diagnostics` or extend the `binding`
   status set (as `missing_record` / `missing` do).
4. **`relation_appraisal` in the standing case.** Proposed: `performed`
   (the context was read and applied). Alternative: `not_performed`, since
   with no accepted standing there is nothing to appraise.
5. **What independence is required between.** Proposed: the observer (who
   asserts the link) and the approver. The corpus has no separate role for
   the party whose operation is observed, so the other reading needs a new
   role. Also to agree: whether a basis would come from the context or as
   signed evidence, and whether "absent" is `null` (proposed) or an omitted
   member.
6. **Evidence by reference or by copy.** Proposed: by reference. If the six
   files are copied into the case directories, a reader that does not read
   `relying-context.json` would treat it as an extra file (as in
   `edge/unrelated-file-added`) and report `matches_approval`. Whichever is
   chosen, a reader that does not apply the declared context should report
   that it cannot evaluate these cases, not a verdict.
7. **Scope.** Proposed: deployment only. Alternative: the same two contexts
   over `insurance/limited` and `refund/limited` as well (six cases).

## Licence

Offered under the licence of the folder it is added to (Apache-2.0 for
reference files and tooling, per `CONTRIBUTING.md`).
