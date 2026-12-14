# Demo script (about 5 minutes)

Everything below uses the synthetic fixture `acme-orders` (deliberately vulnerable code, fake credentials only).

## 0. Start

```bash
docker compose up --build        # or: docker build -t contextguard . && docker run --env-file .env.example -p 8080:8080 contextguard
```

Open http://localhost:8080 and sign in as `admin`. The one-time password is shown by
`docker compose exec app cat /data/initial-admin-password`. On **Account & users**, add two accounts for the demo:
`alice` (developer) and `bob` (approver).

## 1. Full scan with evidence and a verified fix

1. **Full repository** → **Run full scan** on `acme-orders`: findings ranked by priority, each with a status, reachability and reason.
2. Open the command injection in `reports.py:8`: source, sink and the call path from the route.
3. Click **Generate fix**: the patch is proposed and verified (re-scan clean, the repository's tests unchanged, the exploit probe reproduced before the fix and
   blocked after it). Only a verified patch can be applied.
4. Show a *likely non-actionable* finding (e.g. the SQL in `get_order` with an `int()` cast) and its reason.

## 2. Diff scan: the 7 statuses

1. **Diff analysis** with `pr-101-customer-lookup-and-discounts`: newly introduced, modified, exposed by the change,
   pre-existing but relevant, pre-existing and unrelated, resolved and likely non-actionable all appear, each with a reason.
2. Open the `eval` finding: *exposed by the change*, because a new route now reaches it. The prior "accepted risk"
   decision on it is shown as **conflicting**, not applied.
3. Open the context panel: every piece of selected context says why it was picked, and what was skipped says why not.
4. The gate is **FAILED**, with the policy version shown next to the verdict.

## 3. Decision memory and maker ≠ checker

1. Sign out and sign in as `alice`. **Diff analysis** with `pr-102-invoices`. On `db.get_invoice`, prior decision #1 (false positive, `int()` cast) is surfaced as
   *applicable*: it awaits confirmation and changes nothing by itself.
2. Signed in as `alice`, click **Confirm prior decision applies**. The reviewer field shows `alice` and cannot be
   changed. The finding now shows **awaiting approval by a second reviewer**.
3. On the **Decision memory** page `alice` sees no Approve button (developers cannot approve). Sign out, sign in as
   `bob` and approve: the review now counts and the lineage shows both decisions.
4. On the **Audit & reports** page, the sign-ins and the approval are listed under each person's name, and the hash
   chain is verified (`contextguard audit verify` does the same from the terminal).

## 4. Pipeline

**CI pipeline** → **Run pipeline** on PR-101: gate fails → fixes verified and applied → re-scan → gate passes → simulated deploy, with a
deployment manifest in the audit log.

## 5. Where developers meet it

Run from a clone of this repository with the requirements installed (`pip install -r code/requirements.txt -c code/constraints.txt`).

```bash
cd code/src
python -m contextguard install-hooks /path/to/your/repo     # pre-push hook
```

- Commit a risky change in that repository and `git push`: the hook prints the blocking findings and stops the push.
- In VS Code with `contextguard.vsix` installed, the same findings appear as squiggles; the lightbulb offers a verified fix.
- Open a pull request in a repository with `.github/workflows/security-gate.yml`: the same verdict appears as a check
  and a PR comment.

## 6. Following a real repository (optional, needs internet)

- As admin, **Full repository → Add from Git**: paste the https URL of one of your own GitHub repositories and click
  **Clone**. Run a full scan of it.
- Push a branch to GitHub, click **Fetch latest**, then **Diff analysis → Compare two branches**: base `main`, changes
  from your branch. Only what the branch changed since it left `main` is judged.
- With the CI gate connected ([GIT_AND_CI.md](GIT_AND_CI.md)), open a pull request: its result appears under
  **CI results**. Mark a finding there as a false positive, have a second person approve it, and push again: the next CI
  run imports the decision and the finding no longer blocks.
