# Decision memory: schema artifact

| File | Content |
|---|---|
| [`schema.sql`](schema.sql) | SQLite DDL for decisions, approvals, scans and the audit log, including the append-only triggers |
| [`decision.schema.json`](decision.schema.json) | JSON Schema of a decision record and of a *surfaced match* attached to a finding |
| [`example-export.json`](example-export.json) | Real output on the synthetic fixture: a prior decision is surfaced on PR-102 (not applied), Alice confirms it, her own approval is refused, Bob approves, and only then does the review count |
| [`generate.py`](generate.py) | Regenerates `schema.sql` and `example-export.json` from the code (`python docs/decision-memory/generate.py`) |

## Governance rules (enforced in code and covered by tests)

1. **Never auto-suppress.** Similarity only *surfaces* a prior decision (`finding.memory[]`). The finding keeps its
   status, and the UI shows "awaiting confirmation" or "needs human review".
2. **Applicability is evaluated, not assumed.** Precedence `not_approved > out_of_scope > expired > conflicting > applicable`:
   * `not_approved`: the record is still `pending` (an unverified historical review);
   * `out_of_scope`: the decision's `scope.systems` / `scope.repos` / `scope.paths` do not cover the finding (its evidence is not evaluated);
   * `expired`: `valid_until` is in the past;
   * `conflicting`: an evidence claim no longer holds (e.g. `not_reachable_from_user_input`, but a new route now reaches the
     sink), or a `fixed` finding re-appears;
   * `applicable`: everything matches, and an engineer must still confirm.
3. **Routing:** `applicable` → `awaiting_confirmation`; everything else → `human_review` (`GET /api/decisions/review-queue`).
4. **Preserve history:** rows can never be updated or deleted (SQLite triggers). Confirmation or rejection inserts a new row
   with `action = confirmed_prior | rejected_prior` and `related_prior_id`. A reclassification of the same finding inserts
   a row with `supersedes_id`. `GET /api/decisions/{id}/history` returns the full lineage.
5. **Maker ≠ checker:** a decision whose disposition is in `policy.yaml → exceptions.honour_dispositions`
   (false positive, accepted risk, mitigated) needs a second, different person to approve it
   (`POST /api/decisions/{id}/approvals`, the **Approve / Reject** buttons on the Memory page). Until then the finding
   shows `awaiting_approval`. Approvals are their own append-only table. With login on, the reviewer and approver are
   the signed-in users and only the approver role can approve; in single-user mode the typed names are compared case-
   and whitespace-insensitively. A rejection is final for that decision: record a new one if needed.
6. **Gate:** only decisions on the exact fingerprint that are reviewed, applicable, approved by a second person and have
   a disposition in `policy.yaml → exceptions.honour_dispositions` are honoured. The verdict lists each exception with
   `reviewer` and `approved_by`.
7. **Tamper evidence:** every decision, approval, scan, fix and gate result is written to the audit log, whose entries
   are hash-chained. `contextguard audit verify` (or `GET /api/audit/verify`) recomputes the chain and reports the first
   entry that was changed, deleted or reordered.

## Evidence claim types

| type | value | holds when |
|---|---|---|
| `sanitizer` | e.g. `"int"` | the sanitiser is still on the source→sink path |
| `not_reachable_from_user_input` | - | reachability level is not `user-input` |
| `reachability_level` | e.g. `["internal","none"]` | current level is one of the values |
| `path_glob` | e.g. `"tests/*"` | file matches the glob |
| `max_severity` | e.g. `"medium"` | current severity ≤ value |

Suggested claims are generated for every finding (`finding.suggested_claims`), so reviewers rarely type them by hand.

## Historical precedents (optional)

A scanned repository may ship review records of *other* systems (`participant_reference/historical_findings.csv`).
`history.py` imports each record once (idempotent, keyed by `external_id`). The record keeps its id, system alias (as
`scope.systems`), review period and verification status. `MAPPING` maps each record to a ContextGuard rule plus a few
*signals* taken from its evidence summary. Similarity is `0.6 + 0.4 × (fraction of signals matched)` for the same rule,
and a precedent is surfaced from 0.8 up.

Because the scope is another system, a precedent is always shown as `out_of_scope` (or `not_approved` while the record
is unverified): context for the engineer, never a decision. Adopting a precedent (`prior_id` = the precedent's row)
records a **new** decision for this repository and path, with `related_prior_id` pointing to the precedent. The
precedent itself is never changed.

## Seeded scenario (synthetic fixture, `code/src/sample_data/reviewed_findings.json`)

| # | Decision | Outcome in scans |
|---|---|---|
| 1 | `get_order` SQL f-string is a false positive (`int()` cast), valid until 2027-06-30 | PR-102 `get_invoice` → **applicable**, awaits confirmation, then a second approver |
| 2 | `calc.evaluate` eval is an accepted risk (not reachable from user input) | PR-101 adds a route reaching it → **conflicting**; the gate ignores it |
| 3 | test secret is a false positive, valid until 2026-10-31 | **expired** → review queue |
| 4 | `search_orders` SQLi is a true positive | stays reported |
| 5 | open admin port accepted in another repo (`acme-payments`) | **out_of_scope** for `acme-orders` |
