# Making the gate enforceable: branch protection

Hooks run on developers' machines and can be skipped (`git push --no-verify`). What makes ContextGuard's verdict
binding is the server side: `main` only accepts changes through a pull request whose checks are green and that a
**different person** approved. This is a repository setting, not code. It takes a few minutes.

## 1. Settings → Branches → Add branch ruleset (or classic branch protection rule) for `main`

| Setting | Value | Why |
|---|---|---|
| Restrict deletions / Block force pushes | on | history (and the audit trail it carries) cannot be rewritten |
| Require a pull request before merging | on | every change goes through review and the gate |
| Required approvals | **1** or more | **maker ≠ checker**: the author can never approve their own change |
| Dismiss stale approvals when new commits are pushed | on | an approval covers exactly what was reviewed |
| Require review from Code Owners | on | the files that change the rules need their owners (see 2.) |
| Require approval of the most recent reviewable push | on | the last pusher cannot be the only approver |
| Require status checks to pass | on, with **`security-gate / contextguard`** and the `ci` jobs (`python-tests`, `ui-e2e`, `vscode-extension`, `docker`) | the gate result blocks the merge button |
| Require branches to be up to date before merging | on | the gate judged the code that will actually be merged |
| Do not allow bypassing the above settings / Include administrators | on | no silent exceptions |

The check names appear in the list after the workflows have run once on a pull request.

## 2. Code owners for the files that change the rules

Create `.github/CODEOWNERS` with your security reviewers (GitHub user or team names), for example:

```text
# who must approve changes to the rules that judge every change
/.contextguard.yml                              @your-org/appsec
/code/src/contextguard/data/policy.yaml         @your-org/appsec
/.github/workflows/                             @your-org/appsec
/code/src/contextguard/hooks.py                 @your-org/appsec
```

Two more safeguards are built into ContextGuard itself:

- The security-gate workflow runs the engine and policy from the **base branch**, not from the pull request, so a
  change cannot weaken the check that judges it.
- `.contextguard.yml` exclusions are read from the **base branch** too: a pull request that adds an exclusion is
  still scanned in full, and the PR comment says the edit only applies after it is merged.

## 3. Code scanning (optional)

With code scanning available for the repository (public repositories, or GitHub Advanced Security), the SARIF
uploaded by the security gate shows findings in **Security → Code scanning** and on the changed lines of the pull
request. Without it the upload step is skipped with a warning; the PR comment and the check still work.

## 4. Same settings from the command line

Classic branch protection with the GitHub CLI (an admin token is required; adjust the check names):

```bash
gh api -X PUT repos/OWNER/REPO/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": { "strict": true, "contexts": ["contextguard", "python-tests", "ui-e2e", "vscode-extension", "docker"] },
  "enforce_admins": true,
  "required_pull_request_reviews": { "required_approving_review_count": 1, "dismiss_stale_reviews": true,
                                     "require_code_owner_reviews": true, "require_last_push_approval": true },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
```

## How this relates to decisions inside ContextGuard

Branch protection gives maker ≠ checker for **code**. ContextGuard applies the same rule to **security decisions**:
a false-positive or risk-acceptance decision only changes the gate after a second, different person approves it in
the dashboard (`POST /api/decisions/{id}/approvals`). Both people are the signed-in users, and only accounts with the
approver role can approve. Give that role to the same people who review security changes on GitHub.
