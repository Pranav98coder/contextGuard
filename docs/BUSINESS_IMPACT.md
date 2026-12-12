# Business impact summary

## The cost we target

| Pain | Today | With ContextGuard |
|---|---|---|
| **Alert fatigue** | Scanners report everything on every PR, and developers learn to ignore them. | A PR shows *its own* risk first. On `candidate-b`, the 3 findings the change introduced are on top. The 4 pre-existing ones are labelled *unrelated* with a reason. |
| **False positives** | Each one is re-triaged by AppSec, again and again. | Validators explain look-alikes with evidence: an `ORDER BY` from a fixed allow-list with a bound filter, an `int` path parameter validated by FastAPI, a Terraform policy only written to a local file. Bandit alone gives 39 raw results on `atlas-order-services`. ContextGuard gives 8 ranked actionable findings and 0 false positives. |
| **Missing context in reviews** | A new endpoint that forgets the auth guard looks like ordinary code in the diff. | The context engine compares the change with its sibling routes. *"Depends(current_principal) protects 14 of 16 sibling routes but is missing on /api/v1/customers/{customer_id}/summary"* and *"customer_id: int there vs str here"*. |
| **Unsafe suppression** | "Ignore" lists and old reviews hide regressions. | Decisions are re-validated on every scan: *applicable, expired, conflicting, out of scope, not approved*. Historical reviews of other systems are shown as evidence only. An engineer adopts a precedent explicitly, and lineage is kept. |
| **Slow fixing** | Tickets bounce between AppSec and developers. | Ready patches are verified by a re-scan, the repository's own tests and an exploit probe before a human reviews them. On `candidate-b`, all 3 blocking findings were fixed and the build deployed in about 16–18 s. |
| **Audit effort** | Evidence is scattered across tools and chats. | Append-only decision history, a hash-chained audit log anyone can verify, the policy version on every verdict, SARIF, the PR comment and an OWASP-mapped report all come from the same run. |
| **Rubber-stamped exceptions** | One person can mark a finding "accepted" and ship. | Maker ≠ checker: an exception only counts for the gate after a second, different person approves it. |
| **Feedback comes too late** | Developers learn about issues days after writing the code. | The same engine runs in the editor on save, on `git push` and on the pull request, with identical results. |

## Measured

`docs/evaluation/EVALUATION.md` in this repository is generated on the synthetic fixture. The numbers for the external
service were measured the same way with its archive in `repo-archives/` (`python -m contextguard evaluate` then adds it
to the report).

* **External sample service `atlas-order-services`** (FastAPI; scanned from its archive in `repo-archives/`, not part of this repository):
  * Scenario A: 8/8 expected findings, 0 false positives, 2/2 non-actionable correctly set aside, 2 probes flagged *needs context*, 5/5 precision traps passed.
  * Diff focus: 98 and 92 context lines, i.e. 2.9 % and 2.7 % of the repository, every selection explained.
  * Remediation: 6 automatic patches on Scenario A, 3 on `candidate-b`, all verified. 5 exploits reproduced before the fix and blocked after it. Hard-coded credential tables get guidance rather than an automatic patch, because rotation needs a human.
  * Speed: full scan ≈ 0.3 s; diff scan ≈ 0.4–0.6 s.
* **Synthetic fixture `acme-orders`:** 22/22 seeded vulnerabilities across Python, JavaScript, Docker, Terraform and dependencies. 0 false positives. All 7 diff statuses correct (24/24). 19 fixes verified.

## Illustrative value model (assumptions, not measurements)

| Assumption | Value |
|---|---|
| Pull requests per month (mid-size team) | 400 |
| Findings shown per PR by a repo-wide scanner | 15 |
| Share not caused by the PR, or false positives | 60 % (`candidate-b`: 4 of 7 not caused by the change) |
| Developer/AppSec time per triaged finding | 5 min |

* **Triage avoided:** 400 × 15 × 60 % × 5 min ≈ **300 hours per month** no longer spent on findings the PR did not cause. These findings stay visible and labelled; they are not hidden.
* **Remediation:** if half of the blocking findings use a verified auto-fix that saves 30 min each, at 0.5 blocking findings per PR, that is **≈ 50 hours per month**.
* **Risk:** regressions hidden behind stale or foreign "accepted" decisions are caught at PR time instead of in production. Every exception is reviewed, time-boxed and attributable.

Replace these assumptions with your organisation's numbers. `python -m contextguard evaluate` produces the measured inputs
for any repository that has a ground-truth file.

## Adoption path

1. Run in CI as **advisory only** (`--no-gate`) and post the PR comment. Offer the VS Code extension and the pre-push hook
   to developers who want earlier feedback.
2. Import existing triage as precedents (as the HIST records are), with scope and expiry set.
3. Enable the gate only for critical/high *newly introduced / modified / exposed* findings.
4. Make the security-gate check required through branch protection ([BRANCH_PROTECTION.md](BRANCH_PROTECTION.md)).
5. Widen the gate to *pre-existing but relevant* once the backlog is triaged.
