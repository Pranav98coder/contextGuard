# ContextGuard

Adaptive, context-aware vulnerability detection and remediation.

ContextGuard finds security issues in a whole repository or in a single change, uses the surrounding code to decide
what is really exploitable, remembers how engineers judged similar issues before (without ever silencing a finding on
its own), and proposes fixes that are verified before anyone applies them. The same engine runs in the editor, on
`git push`, on every pull request and in a web dashboard. Everything runs offline.

![Architecture](docs/architecture/architecture.png)

## The problem

Security scanners report every pattern match on every change. Developers learn to ignore the noise, real issues hide
in it, old "accepted" decisions silently suppress new regressions, and fixes bounce between AppSec and developers.

## What ContextGuard does

| Capability | How |
|---|---|
| **Full-repository scan** | Python taint analysis (Flask and FastAPI aware), JS/Java/Go rules, IaC (Dockerfile, Terraform, Kubernetes), dependencies with reachability, Bandit as a second opinion. Findings are ranked by severity × confidence × exploitability. |
| **Diff scan with just enough context** | Starting from the changed lines, it selects the callers, guards, sibling routes, config, dependencies and tests needed to judge the change, and says why each piece was picked. |
| **7 change statuses** | newly introduced · modified · exposed by the change · pre-existing but relevant · pre-existing and unrelated · resolved · likely non-actionable, each with a reason. |
| **Decision memory** | Prior decisions are surfaced as evidence and re-checked (applicable, expired, conflicting, out of scope, not approved). Nothing is ever suppressed automatically. Append-only, with full lineage. |
| **Maker ≠ checker** | A false-positive or risk-acceptance decision only counts for the gate after a second, different person approves it. |
| **Verified remediation** | AST-guided patches, verified on a throw-away copy by re-scan, the repository's own tests and an exploit probe that must succeed before the fix and fail after it. |
| **Policy gate** | `policy.yaml` decides pass, fail or **incomplete** (an analyzer crashed: never pass on partial results). Every verdict records the policy version and hash. |
| **Login and roles** | Sign-in with viewer, developer, approver and admin roles. Every decision, approval and audit entry is recorded under the signed-in identity, so maker ≠ checker cannot be faked by typing another name. |
| **Tamper-evident audit log** | Scans, decisions, approvals, fixes and gate results are hash-chained; `contextguard audit verify` detects any edit. |
| **Developer workflow** | VS Code extension, pre-push / pre-commit hooks, a CI security gate with SARIF and a PR comment, and a dashboard with a live pipeline. |
| **Repositories from Git, CI results** | Add a repository by its https URL, **Fetch latest**, compare two branches like a pull request. The CI gate reports every pull request to the dashboard and imports the decisions approved there, with a revocable API token that can never approve. |

## Quick start

### Docker (dashboard + API)

```bash
docker compose up --build
```

Open http://localhost:8080 (API docs at `/docs`) and sign in as `admin`. On the first start a one-time password is
generated; read it with:

```bash
docker compose exec app cat /data/initial-admin-password
```

The file holds the username on its first line and the password on its second
(or set `CG_ADMIN_PASSWORD` in a `.env` file before the first start). Then change it on the **Account & users** page and
add accounts for your team. Without Compose: `docker build -t contextguard .` then
`docker run --env-file .env.example -p 127.0.0.1:8080:8080 contextguard`. The synthetic fixture `acme-orders` is
preloaded; [docs/DEMO.md](docs/DEMO.md) is a five-minute walkthrough.

### Local (Python 3.12, Node 22 for the UI)

```bash
pip install -r code/requirements.txt -c code/constraints.txt
(cd code/src/frontend && npm ci && npm run build)
cd code/src && python -m contextguard serve          # http://127.0.0.1:8080, data in ./.data
```

The first admin password is then in `.data/initial-admin-password`. `CG_AUTH=off` starts it without login, for trying it
out alone on your own machine.

### Users and roles

| Role | Can |
|---|---|
| viewer | read scans, findings, decisions, reports and the audit log |
| developer | + run scans and the pipeline, propose / verify / apply fixes, record decisions |
| approver | + approve or reject **someone else's** decision (maker ≠ checker) |
| admin | + add repositories (zip upload or Git URL), manage users and API tokens |

Admins manage accounts on the **Account & users** page, or from the command line (the password is asked for, never
passed as an argument):

```bash
cd code/src && python -m contextguard user add priya --role approver --name "Priya S"
```

### CLI

Run from `code/src` (or put it on `PYTHONPATH`):

```bash
python -m contextguard full acme-orders                                  # full scan of a known repo or a path
python -m contextguard diff /path/to/repo --base origin/main --sarif out.sarif --comment pr.md
python -m contextguard diff /path/to/repo --staged                      # staged changes
python -m contextguard fix <scan-id> <fingerprint>                      # propose + verify one fix (JSON)
python -m contextguard audit verify                                     # check the audit hash chain
python -m contextguard pipeline                                         # build → test → scan → gate → fix → deploy
```

Exit code **2** means the gate failed or is incomplete, so scripts and CI can block on it.

### Git hooks

```bash
cd code/src && python -m contextguard install-hooks /path/to/your/repo [--pre-commit]
```

The pre-push hook scans exactly the commits being pushed and blocks on a failed gate. A crash in the tool never blocks
a push; the CI gate is the backstop. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#22-git-hooks-codesrccontextguardhookspy).

### VS Code extension

Build with `cd code/integrations/vscode && npm ci && npm run package` (or download `contextguard-vsix` from a CI run),
then **Extensions → … → Install from VSIX**. Set `contextguard.enginePath` to this repository. Details:
[code/integrations/vscode/README.md](code/integrations/vscode/README.md).

### CI security gate

`.github/workflows/security-gate.yml` scans every pull request with the engine and policy from the **base** branch,
uploads SARIF, keeps one PR comment up to date and fails the check on exit 2. Make it a required check with
[docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md). Templates for other repositories (GitHub Actions, GitLab CI) are in
`code/integrations/ci/`.

### Repositories from Git and CI results

Admins add a repository by URL on **Full repository → Add from Git**; **Fetch latest** brings it up to date and
**Diff analysis → Compare two branches** checks a branch like a pull request. To see every pull request on the dashboard,
give the CI gate an API token (variable `CG_SERVER_URL`, secret `CG_SERVER_TOKEN`): it then imports the decisions approved
on the dashboard before scanning and reports its result to **CI results**. The server must be reachable from CI (HTTPS or a
self-hosted runner). Step by step: [docs/GIT_AND_CI.md](docs/GIT_AND_CI.md).

## Repository layout

```text
code/src/contextguard/        engine, API, CLI, hooks (Python)
  analyzers/                  python_ast, generic, iac, sca, bandit_adapter
  data/                       policy.yaml, advisories.json, ground truth
code/src/frontend/            React dashboard (Vite)
code/src/sample_data/         synthetic vulnerable fixture acme-orders + two sample changes
code/integrations/vscode/     VS Code extension (TypeScript)
code/integrations/ci/         CI templates for other repositories
code/test/                    pytest suite; e2e/ Playwright tests
docs/                         architecture, technical docs, decision memory, evaluation, demo
repo-archives/                optional zips of other repositories to scan (never committed)
.github/workflows/            ci.yml (tests) and security-gate.yml (scans pull requests)
.contextguard.yml             exclusions for this repository's own scan
```

## Tests

```bash
python -m pytest                                                   # from the repository root, offline
(cd code/test/e2e && npm ci && npx playwright test --trace off)    # starts its own server; needs the UI built first
(cd code/integrations/vscode && npm ci && npm test)
```

CI runs all three plus a Docker build whose tests run with `--network=none`. Tests that need an external repository
archive (`test_atlas_archive.py` and the matching browser tests) are skipped unless its zip is in `repo-archives/`.

## Configuration

All settings are environment variables with safe defaults; see [.env.example](.env.example). Notable ones:
`CG_DATA_DIR`, `CG_AUTH` (`on` by default), `CG_ADMIN_USER` / `CG_ADMIN_PASSWORD` (first admin), `CG_SESSION_HOURS`,
`CG_COOKIE_SECURE`, `CG_LLM_PROVIDER` (`none` by default; `ollama` for optional local explanations), `CG_REPO_ARCHIVES_DIR`,
`CG_POLICY_FILE`, `CG_GIT_HOSTS` / `CG_GIT_TOKEN` / `CG_GIT_TOKEN_HOST` / `CG_GIT_TIMEOUT` (repositories from Git).

## Security notes

- Only synthetic data is included. `code/src/sample_data/` is **deliberately vulnerable** and its credentials are fake;
  it is excluded from this repository's own scan by `.contextguard.yml`.
- Scanned code is parsed, never executed, during analysis. Fix verification runs the scanned repository's tests and
  probes in a throw-away copy; only scan code you trust to run.
- **Login is on by default.** Only `/health` and the sign-in call are public; every other API route checks the role it
  needs. Passwords are stored as salted PBKDF2 hashes; sessions are HttpOnly, SameSite=Strict cookies that expire
  (8 hours by default) and end on sign-out, password change or when an admin disables the account. Five wrong
  passwords lock an account for 15 minutes. Cross-site POSTs are refused. Logins, failed logins and user changes are
  in the audit log.
- The server listens on `127.0.0.1` by default, and Compose publishes the port to this computer only. To share the
  dashboard, put it behind HTTPS (a reverse proxy) so the cookie is sent encrypted (`CG_COOKIE_SECURE` then marks it
  Secure automatically). For a company, connecting the same roles to single sign-on (OIDC) is the next step.
- Only admins can add repositories (upload or Git URL), because fix verification runs that repository's own tests. Run
  those in a separate sandbox before scanning code you don't trust. Clones are https-only to allowed hosts, ignore the
  server's git configuration, run no hooks and check out symbolic links as plain files; a private-repository token
  (`CG_GIT_TOKEN`) is never stored in the clone.
- Automation uses **API tokens** (`Authorization: Bearer cgt_...`): created by an admin, shown once, stored as a hash,
  expiring and revocable, and limited to the viewer or developer role, so a token can never approve a decision or
  administer the server.
- `CG_AUTH=off` is a single-user mode for your own laptop: no login, names are typed in, and the dashboard shows a
  warning. Never use it on a shared server.
- The optional LLM only writes explanations. It never decides findings, statuses or the gate.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Every box in the diagram, in plain language |
| [docs/TECHNICAL_DOCUMENTATION.md](docs/TECHNICAL_DOCUMENTATION.md) | Design decisions, algorithms, API, testing, limitations |
| [docs/decision-memory/](docs/decision-memory/README.md) | Schema, governance rules, example export |
| [docs/evaluation/EVALUATION.md](docs/evaluation/EVALUATION.md) | Measured results against the ground truth |
| [docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md) | Making the gate enforceable on GitHub |
| [docs/GIT_AND_CI.md](docs/GIT_AND_CI.md) | Repositories from Git, comparing branches, connecting the CI gate to the dashboard |
| [docs/BUSINESS_IMPACT.md](docs/BUSINESS_IMPACT.md) | Value model and adoption path |
| [docs/DEPENDENCIES_AND_LICENSES.md](docs/DEPENDENCIES_AND_LICENSES.md) | Third-party components and licences |
| [docs/DEMO.md](docs/DEMO.md) | Five-minute demo script |
