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
| **Tamper-evident audit log** | Scans, decisions, approvals, fixes and gate results are hash-chained; `contextguard audit verify` detects any edit. |
| **Developer workflow** | VS Code extension, pre-push / pre-commit hooks, a CI security gate with SARIF and a PR comment, and a dashboard with a live pipeline. |

## Quick start

### Docker (dashboard + API)

```bash
docker compose up --build
```

Open http://localhost:8080 (API docs at `/docs`). Without Compose: `docker build -t contextguard .` then
`docker run --env-file .env.example -p 8080:8080 contextguard`. The synthetic fixture `acme-orders` is preloaded;
[docs/DEMO.md](docs/DEMO.md) is a five-minute walkthrough.

### Local (Python 3.12, Node 22 for the UI)

```bash
pip install -r code/requirements.txt -c code/constraints.txt
(cd code/src/frontend && npm ci && npm run build)
cd code/src && python -m contextguard serve          # http://localhost:8080, data in ./.data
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
`CG_DATA_DIR`, `CG_API_TOKEN`, `CG_LLM_PROVIDER` (`none` by default; `ollama` for optional local explanations),
`CG_REPO_ARCHIVES_DIR`, `CG_POLICY_FILE`.

## Security notes

- Only synthetic data is included. `code/src/sample_data/` is **deliberately vulnerable** and its credentials are fake;
  it is excluded from this repository's own scan by `.contextguard.yml`.
- Scanned code is parsed, never executed, during analysis. Fix verification runs the scanned repository's tests and
  probes in a throw-away copy; only scan code you trust to run.
- The API token is optional and off by default for local use. Set `CG_API_TOKEN`, or put the dashboard behind your
  single sign-on, before sharing it. Without it a self-scan reports the API routes as missing authentication.
- Reviewer and approver names are typed in, not authenticated. Maker ≠ checker is only as strong as the identities
  behind it; connect it to SSO for production use.
- The optional LLM only writes explanations. It never decides findings, statuses or the gate.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Every box in the diagram, in plain language |
| [docs/TECHNICAL_DOCUMENTATION.md](docs/TECHNICAL_DOCUMENTATION.md) | Design decisions, algorithms, API, testing, limitations |
| [docs/decision-memory/](docs/decision-memory/README.md) | Schema, governance rules, example export |
| [docs/evaluation/EVALUATION.md](docs/evaluation/EVALUATION.md) | Measured results against the ground truth |
| [docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md) | Making the gate enforceable on GitHub |
| [docs/BUSINESS_IMPACT.md](docs/BUSINESS_IMPACT.md) | Value model and adoption path |
| [docs/DEPENDENCIES_AND_LICENSES.md](docs/DEPENDENCIES_AND_LICENSES.md) | Third-party components and licences |
| [docs/DEMO.md](docs/DEMO.md) | Five-minute demo script |
