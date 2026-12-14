# Repositories from Git and CI results

Without this, the dashboard only knows the repositories someone uploads as a zip, and it never sees the pull requests
that CI checks. With it:

- an admin adds a repository **by its Git URL**; anyone with the developer role brings it up to date with **Fetch latest**;
- **Diff analysis → Compare two branches** judges what a branch changed since it left the base branch, like a pull request;
- the **CI security gate** reports every pull request to the **CI results** page, and before each scan it imports the
  decisions approved on the dashboard, so a finding approved as a false positive stops blocking.

```text
 GitHub ── clone / fetch (https, read-only) ──▶ dashboard: Full repository, Diff analysis (compare branches)
   │
   └─ pull request ─▶ security-gate.yml
                        1. GET  /api/decisions/export   approved decisions ─▶ this run's decision memory
                        2. contextguard diff            same engine, whole-repository context
                        3. POST /api/ci/results         ─▶ dashboard: CI results (decisions and approvals happen there)
```

## 1. Add a repository from Git

**Full repository → Add from Git** (admins): paste `https://github.com/owner/repo.git`, optionally a name and a branch,
and click **Clone**. From the command line the same thing is `POST /api/repos/git` with `{"url": ..., "name": ..., "branch": ...}`.

- Only `https://` URLs to an allowed host: `CG_GIT_HOSTS` (default `github.com,gitlab.com,bitbucket.org`; `*` for any).
  No credentials in the URL, no ssh or other protocols.
- **Private repositories:** create a read-only token (on GitHub: a fine-grained token with *Contents: read-only* for that
  repository) and set it on the server as `CG_GIT_TOKEN` in `.env`. It is sent only to `CG_GIT_TOKEN_HOST` (default
  `github.com`) as a header for the one git command, and is never written to `.git/config`, a URL or the database.
- The clone ignores the server's own git configuration, never prompts, checks out symbolic links as plain files, runs no
  hooks and stops after `CG_GIT_TIMEOUT` seconds (default 300). The working tree may be at most 4 × `CG_MAX_UPLOAD_MB`.
- Admins only, like uploads: fix verification later runs that repository's tests.

**Fetch latest** (developer role) fetches every branch and resets the dashboard's copy to the tracked branch. The
repository card shows the branch, the latest commit and when it was last fetched. Every clone and fetch is in the audit log.

## 2. Compare two branches

**Diff analysis → Compare two branches (repository from Git)…**, choose the base (e.g. `main`) and the branch with the
changes. ContextGuard diffs the branch against the point where it left the base (their merge-base), so newer commits on
the base are not counted as part of the change. The result is a normal diff scan: context, 7 statuses, fixes, decisions.
API: `POST /api/scans/diff` with `{"repo": "...", "base_ref": "origin/main", "head_ref": "origin/feature"}`. Refs are
checked (no options, no ranges) and resolved to commits before git sees them.

## 3. Connect the CI security gate

The workflow `.github/workflows/security-gate.yml` already contains the two optional steps; they run when the repository
has the variable `CG_SERVER_URL`.

1. **The server must be reachable from the CI runner.** A dashboard on `127.0.0.1` is not. Deploy it behind HTTPS
   (a reverse proxy with a certificate), or run the workflow on a self-hosted runner in the same network.
   The client refuses to send its token over plain `http://` except to the same machine.
2. **An account for CI.** On **Account & users**, add a user `ci` with the role **developer**.
3. **A token.** In **API tokens**, choose `ci`, role `developer`, a validity (default 90 days) and click **Create token**.
   Copy it: it is shown once. Only its SHA-256 hash is stored. It can be revoked at any time, and it stops working when it
   expires or the account is disabled.
4. **GitHub settings** of the repository (Settings → Secrets and variables → Actions):
   - variable `CG_SERVER_URL` = `https://contextguard.example.com`
   - secret `CG_SERVER_TOKEN` = the token
   - optional variable `CG_REPO_NAME` = the repository's name on the dashboard, if it differs from the GitHub name.
     Decisions are scoped to a repository name, so CI and dashboard must use the same one.

What each run then does:

| Step | Command | Needs |
|---|---|---|
| import decisions | `contextguard remote pull-decisions --repo NAME` | viewer |
| scan | `contextguard diff … --repo-name NAME --json cg.json` | - |
| report | `contextguard remote push-result cg.json --repo NAME --pr N --sha S --ref R --run-url U` | developer |

Both server steps are `continue-on-error`: if the server is down, the gate still runs, honouring **no** exceptions
(stricter, never weaker). Pull requests from forks get no secrets, so they skip both steps.

## Security model

- **Tokens can never approve or administer.** A token has the role viewer or developer, never more than its account,
  so automation cannot be the second person in maker ≠ checker, cannot manage users and cannot add repositories.
- **The server re-applies its own policy and memory** to a reported result. The **CI results** page shows CI's verdict
  (with the policy version and hash CI used) next to the verdict with today's decisions.
- **Exports contain decisions only** (reviewer, approvers, scope, evidence, validity), no source code. Historical
  precedents are not exported; every installation seeds those itself.
- A reported result has no workspace on the server, so fixes and re-scans are refused for it; reviewers record
  decisions as usual, or compare the branch on **Diff analysis** to get fixes.
- Every token creation and revocation, clone, fetch, CI report and decision import is in the hash-chained audit log.

## Limits

- One tracked branch per repository; other branches are compared, not scanned in full.
- Fetching is manual (**Fetch latest**) or happens through CI reports; there is no webhook or GitHub App yet.
- `CG_GIT_TOKEN` is one token per server. Use one with read-only access to the repositories you add.
