# ContextGuard: technical documentation

## 1. Problem understanding

The goal is a security assistant that behaves like an experienced reviewer rather than a pattern matcher:

1. **Full-repository mode:** find vulnerabilities across code, configuration, infrastructure-as-code and dependencies, and
   rank them by real exploitability rather than by rule severity alone.
2. **Diff mode:** analyse a change with *just enough* surrounding context, explain why that context was selected, and
   classify every finding by its relation to the change (7 statuses).
3. **Remediation:** propose fixes and **prove** that at least one removes the vulnerability without breaking behaviour.
4. **Decision memory:** learn from human triage without ever silently suppressing a finding, and keep a full audit trail
   when decisions change.
5. **Workflow integration:** a policy gate and real-time developer feedback inside an end-to-end build/deploy flow,
   reachable from where developers already work: the editor, `git push` and the pull request.

Constraints we designed for: synthetic data only, offline operation (the LLM is optional), open-source components,
explainability over black-box scoring, and no execution of the scanned code in the analysis path.

## 2. Design decisions

| Decision | Alternatives considered | Why |
|---|---|---|
| **Deterministic static analysis as the core; the LLM is optional and limited to explanations** | LLM-first detection | Reproducible results, offline operation, and auditable reasons. An LLM is never allowed to decide status, severity or suppression. |
| **Own Python AST taint engine plus Bandit for corroboration** | Bandit or Semgrep only | Pattern scanners cannot tell whether user input reaches the sink, whether it was cast or sanitised, or whether an auth decorator protects it. That is exactly the context the problem asks for. Bandit is kept as a second opinion and to measure noise reduction. |
| **Repository index is always the whole repo, but parse-only** | Index only changed files | Diff mode needs callers, routes and auth decorators that live outside the diff. Parsing is cheap (a full scan of a ~50-file FastAPI service takes about 0.3 s); only the *reported* scope is limited. |
| **Scan base and head on the context scope, and match findings by `match_key` + `fingerprint`** | Line-number matching | Lines shift in every PR. `match_key = rule|file|symbol|anchor` survives shifts; `fingerprint = sha1(match_key + normalised snippet)` detects *modified* findings. |
| **Append-only SQLite with triggers for decisions and the audit log** | Mutable rows, external DB | Auditability is a requirement. Changing a decision means adding a new row linked by `supersedes_id` / `related_prior_id`, so the original and the later decision are both preserved. SQLite needs zero setup. |
| **Machine-checkable evidence claims on decisions** | Free-text justification only | A "false positive because of `int()`" decision can be re-verified automatically on every scan. If the cast disappears, the decision becomes **conflicting** instead of hiding a real bug. |
| **Fix verification = re-scan + tests + exploit probe** | Re-scan only | Re-scan proves the warning is gone; tests prove behaviour is kept; the exploit probe proves the *attack* no longer works. |
| **Policy as code (YAML), versioned and fingerprinted** | Hard-coded thresholds | Teams tune blocking severities, statuses and the dispositions they honour without code changes. Every verdict records the policy name, version and SHA-256, so an auditor can tell which rules produced it. |
| **The dashboard follows Git; CI reports to it** | Zip uploads only; or the dashboard runs every PR scan itself | Code changes all the time, so the dashboard clones by URL and fetches; CI, which already scans every pull request with the trusted base-branch engine, reports its result and imports approved decisions. The dashboard is not on the critical path: if it is down, the gate still runs, just without exceptions. |
| **Login with roles; identities come from the session** | Typed-in names, or one shared token | A reviewer or approver name that anyone can type proves nothing. With login, the person recorded on a decision, an approval and every audit entry is the signed-in user, and each API route checks the least role it needs. |
| **Maker ≠ checker for risk decisions** | One engineer can accept a risk alone | A decision that would let the gate pass a finding (false positive, accepted risk, mitigated) counts only after a *second, different* person approves it. |
| **Hash-chained audit log** | Plain append-only table | Triggers stop UPDATE/DELETE through the application, but not someone editing the database file. Each entry stores the hash of the previous one, so any edit or deletion breaks the chain and `contextguard audit verify` reports where. |
| **INCOMPLETE instead of PASSED when an analyzer fails** | Ignore analyzer crashes | A scan that silently skipped an analyzer would pass code nobody checked. A required analyzer failure makes the gate INCOMPLETE (exit 2). |
| **One engine, many entry points** | Separate logic per integration | The dashboard, CLI, git hooks, VS Code extension and CI gate all call the same Python engine, so they always agree. |

## 3. Analysis pipeline

1. **Repo index** (`pyindex.py`): modules, functions with qualified names, the call graph (resolved through imports and
   local type inference for `service.method()` calls), configuration references and test files. Routes come in two styles:
   * **Flask style:** routes and their auth decorators.
   * **FastAPI:** `APIRouter(prefix=…, dependencies=[…])`, `Depends(...)` and `Annotated[..., Depends(...)]` aliases resolved across
     modules, `require_role("administrator")` recognised as admin, nested route factories, and typed parameters. `int`/`UUID`
     parameters are validated by FastAPI; injected dependencies are not user input.
2. **Analyzers**
   * `python_ast.py`: intra-procedural taint with labels `REQUEST` (request args, JSON, form, path params of routes),
     `PARAM:x` (function parameters, resolved inter-procedurally later) and `SANITIZED:fn` (`int`, `float`, `secure_filename`,
     `shlex.quote`, ...). Sinks: SQL execute with f-string, `%`, `+` or `.format`; `subprocess` with `shell=True`, `os.system`;
     `sqlalchemy.text()` built with an f-string; `eval`/`exec`; `open`/`send_file`/`os.path.join` and pathlib `/` joins
     followed by `read_text`/`open`; outbound HTTP to a request-controlled URL without a host allow-list (SSRF, CWE-918);
     `dict(request.headers)` written to logs (CWE-532); `yaml.load`; `pickle`; `requests(verify=False)`; `debug=True`;
     weak hashes; hard-coded secrets and credential tables; routes missing authN/authZ. A route is escalated to high when
     most sibling routes use a guard it lacks. Unauthenticated health/readiness probes are reported as *needs context*.
     Dict/set literals used as `map.get(x)` / `map[x]` count as an allow-list sanitiser.
   * `generic.py`: JS (innerHTML/`document.write`/eval, tokens), Java, Go and secrets.
   * `iac.py`: Dockerfile (root user, `:latest`, secrets in ENV), Terraform (open admin ports, public S3, unencrypted
     storage), Kubernetes/compose (privileged), config-file secrets.
   * `sca.py`: manifests and lockfiles (requirements, `uv.lock`, `poetry.lock`, package.json, pom.xml) checked against `data/advisories.json` (an offline snapshot of
     20 real CVEs/GHSAs). **Reachability:** the package is imported and the vulnerable symbol is used, e.g. `yaml.load`
     for the PyYAML CVE. Package names referenced only in metadata (e.g. a `[tool.<name>.compatibility]` table)
     but absent from the resolved lockfile are listed as inventory notes, never as vulnerabilities.
   * `bandit_adapter.py`: maps Bandit results to our rules, so a finding confirmed by both raises confidence. Unmapped
     medium+ Bandit results are promoted as `BANDIT-*` findings.
3. **Triage** (`triage.py`)
   * **Reachability:** a breadth-first search from the sink's function up the call graph to the routes. Result: user-input,
     internal or none, with the call path.
   * **Exploitability** from the entry point: unauthenticated 1.0, login 0.85, admin 0.6, no entry point 0.3, internal
     0.15, sanitised 0.1, constant 0.05.
   * **Mitigating context:** a record-lookup guard in the caller chain (e.g. the document name must exist in the
     database first) halves exploitability. It is shown as a mitigation, not as a fix.
   * **False-positive validators:** e.g. an `int()`-cast SQL parameter, an `ORDER BY` column taken from a fixed allow-list,
     dummy credentials in tests, a `0.0.0.0` bind that is required in a container, a Terraform policy written only to a local
     file (`hashicorp/local`). These make a finding *likely non-actionable* with a reason. Nothing is silently dropped,
     except path sinks with no user-input path (to avoid duplicate root causes).
   * **Correlation:** duplicates from several scanners are merged and their scanner list kept.
   * **Priority** = severity weight (critical 10, high 7.5, medium 5, low 2.5) × confidence × exploitability.
   * **Disposition:** each finding gets one of `true_positive`, `false_positive`, `needs_context` or `non_actionable`.
     A finding at or above the gate's confidence threshold (0.5) is a `true_positive`.

## 4. Context-selection strategy (diff mode)

`context.py` starts from the changed lines and adds context **only when a rule ties it to the change**. Every item
records `kind`, `file`, `lines` and `reason`. Items that were considered but rejected go to `skipped` with a reason. A line
budget (`CG_CONTEXT_BUDGET_LINES`, default 1500) caps the total; when the budget is exhausted, lower-priority kinds are
skipped and the skip is reported.

| Kind | Selected when | Example reason shown to the developer |
|---|---|---|
| `change` | contiguous runs of added/modified lines | "Changed lines 41-47" |
| `enclosing` | the function or class containing a change | "Function app.lookup_customer contains the change" |
| `data_flow` | a changed function passes a tainted value into another function | "request value flows into db.find_customer(name)" |
| `auth_control` | the auth decorators / `Depends` guards on changed routes, and their definitions | "Depends(current_principal) protects 14 of 16 sibling routes but is missing on /api/v1/customers/{customer_id}/summary" |
| `peer_pattern` | a protected sibling route that shows the established pattern the change departs from | "parameter types differ (customer_id: int there vs str here)" |
| `caller` | callers of a changed function, especially routes | "Route /api/orders calls changed function" |
| `callee` | repository functions called by changed code | "Changed code calls utils.calc.evaluate" |
| `configuration` / `app_config` | config keys referenced by changed code; app run settings | "Changed code reads Config.DB_PATH" |
| `dependency` | manifest entries for packages imported by changed code | "Changed code imports jwt (PyJWT==1.5.0)" |
| `api_contract` | OpenAPI entries for changed routes, or a note that they are missing | "Endpoint not declared in openapi.yaml" |
| `iac` | only if IaC changed or the code references its ports/env/resources | otherwise skipped with the reason |
| `consumer` | client code calling a changed endpoint | otherwise skipped with the reason |
| `test` | tests exercising changed functions or calling a changed route by its HTTP path; gaps are reported as observations | "No test exercises db.find_customer" |

On a ~3 350-line FastAPI service, two typical changes need 98 lines (2.9%) and 92 lines (2.7%) from 6 of 48 files. On the
small synthetic fixture, PR-101 needs 151 of 378 lines (40%) and PR-102 81 lines (22%). Each selected item is visible in the UI drawer and in the JSON/SARIF output.

## 5. Diff classification (7 statuses)

Base and head are scanned on the context scope, then matched:

| Status | Rule |
|---|---|
| newly introduced | no match in base, and the finding touches changed lines |
| modified | matched by `match_key`, but the fingerprint (code) changed in this diff |
| exposed by the change | existed in base, unchanged, but **exploitability increased** (e.g. a new route now reaches it, or a decorator was weakened) or new code calls the vulnerable API/dependency |
| pre-existing but relevant | unchanged, but in the selected context (same flow, same config, callee of changed code) |
| pre-existing and unrelated | unchanged and outside the change's context (listed, not blocking) |
| resolved | in base but not in head (e.g. PR-101 fixes the path traversal) |
| likely non-actionable | a validator concluded it is not exploitable. This overrides the other statuses, and the original change relation is still kept in `change_relation`. |

## 6. Finding correlation and evidence

Each finding carries: `rule_id`, CWE and OWASP category, severity, confidence, exploitability, priority, file, line,
symbol, snippet, **evidence** (source, sink, flow path, sanitisers, scanner list), **validation** (verdict and reasons),
**reachability** (level and call path), **context** (items), **status** and its reason, **remediation** guidance, a
fix-availability flag, **memory** (surfaced prior decisions) and `origin` (human or AI-assisted).

## 7. Decision memory

See [`decision-memory/README.md`](decision-memory/README.md) for the schema. In brief:

* `surface(finding)` finds prior decisions with the same rule: by exact fingerprint (1.0), same location (0.95), or
  structural similarity of the pattern (sink 0.25, construction 0.2, sanitisers 0.3, token shape 0.25; threshold 0.7).
  Patterns outside the decision's path scope surface only at ≥ 0.9 similarity.
* **Historical precedents:** if a scanned repository ships review records of other systems
  (`participant_reference/historical_findings.csv`), `history.py` imports them once (idempotent by `external_id`). Each record is mapped to a rule plus evidence *signals*. Similarity is `0.6 + 0.4 × signals matched`,
  surfaced from 0.8. The record keeps its system alias as `scope.systems`, so on this repo it is `out_of_scope`. Unverified
  records are `pending` and surface as `not_approved`. Adopting one records a **new** decision scoped to this repo and path,
  linked by `related_prior_id`.
* Applicability is evaluated with the precedence **not_approved > out_of_scope > expired > conflicting > applicable**. Evidence claims
  (`sanitizer`, `not_reachable_from_user_input`, `reachability_level`, `path_glob`, `max_severity`) are re-checked against
  the current finding.
* A surfaced decision **never** changes the finding's status. Applicable decisions wait for an engineer's
  confirmation; the others go to the **review queue**.
* Confirming or rejecting writes a new row (`confirmed_prior` / `rejected_prior`) linked to the prior decision.
  Reclassifying the same finding writes a row with `supersedes_id`. Triggers block UPDATE and DELETE.
* The gate honours only decisions on the **exact fingerprint** that are reviewed, in scope, unexpired, non-conflicting
  **and approved by a second person** (`require_second_approver`). Until then the finding shows `awaiting_approval`.
* **Maker ≠ checker:** approvals live in their own append-only `approvals` table. The approver must differ from the
  person who recorded the decision (compared case- and whitespace-insensitively); a rejection is final for that decision.
  With login on, the reviewer and approver are the signed-in users (the names in the request are ignored), and only
  the approver role can approve; in single-user mode (`CG_AUTH=off`) they are typed in and not verified.

## 8. Remediation workflow

1. **Propose** (`remediation.py`): an AST-located fixer rewrites only the vulnerable span and returns a unified diff and
   a rationale. It refuses cases it cannot fix safely, such as HTML built from data, password hashing that needs a
   migration, or a client-side token, and explains why.
2. **Verify** (`verify.py`), on a throw-away copy of the workspace:
   * apply the patch and **re-scan**: the target finding must be gone and **no new findings** may appear;
   * **tests**: run the repository's pytest suite before and after, and require no new failures;
   * **exploit probe** (for SQLi, command injection, eval, path traversal and SSRF): a generated script imports the target
     module in an isolated subprocess (`python -I`). It replaces the sinks with recorders: `sqlite3.connect`, a fake
     SQLAlchemy session for `text()` queries, `subprocess.*`, `os.system`, outbound HTTP, and a sandboxed file tree. It then
     sends an attack payload (class methods included) and checks whether the payload reached the sink. The fix is accepted only if the attack succeeds
     before it and fails after it.
3. **Apply:** the verified patch is written to the scan's workspace (never to the source repo), and the scan is re-run.
   `GET /api/scans/{id}/workspace-patch` returns the combined diff for a PR. Repositories with a `src/` layout get it
   on `PYTHONPATH` for the test run.

## 9. Workflow integration

* **Pipeline** (`pipeline.py`): submit → build (copy and syntax check) → test → scan → gate. If the gate fails:
  feedback → remediate each auto-fixable blocking finding (verify first; a sink already covered by the previous verified patch
  in the same function is reported as such) → re-scan → gate → deploy. A deployment manifest
  records the scan, the gate and the applied fixes. Stages stream to the UI over SSE.
* **CLI exit codes:** `full`/`diff` return 2 when the gate fails or is INCOMPLETE, so CI and hooks can block on it.
* **Git hooks** (`hooks.py`, `contextguard install-hooks`): a pre-push hook scans what is about to be pushed (against the
  remote branch, or `--base` for a new branch) and blocks on exit 2; an optional pre-commit hook scans staged changes.
  Engine errors never block a push (the CI gate is the backstop). The installer honours `core.hooksPath`, refuses to
  overwrite a hook it did not write unless `--force` (which keeps a backup), and keeps its data in `.contextguard/`,
  excluded through `.git/info/exclude`.
* **VS Code extension** (`code/integrations/vscode/`): runs the local engine on demand (**Scan my changes**) and
  reloads automatically whenever the hook writes a new result; shows findings as diagnostics with
  the evidence and status, a gate status-bar item, a quick fix that calls `contextguard fix` (the patch is applied only
  if it was verified and the file is unchanged; it is left unsaved for review) and a command to install the hook.
* **CI security gate** (`.github/workflows/security-gate.yml`): on every pull request it runs the diff scan with the
  engine taken from the *base* branch, uploads SARIF to code scanning, keeps one PR comment up to date and fails the
  check on exit 2. Combined with branch protection ([BRANCH_PROTECTION.md](BRANCH_PROTECTION.md)) this is the step a
  developer cannot skip. Reusable templates for other repositories: `code/integrations/ci/` (GitHub Actions, GitLab CI).
* **Dashboard ↔ CI** ([GIT_AND_CI.md](GIT_AND_CI.md)): with `CG_SERVER_URL` / `CG_SERVER_TOKEN` set, the gate imports
  the decisions that apply to the repository (`GET /api/decisions/export`, with reviewers and approvals; historical
  precedents excluded) into its throw-away memory before scanning, and posts its JSON result to `POST /api/ci/results`.
  The server re-applies its own memory and policy and keeps CI's verdict, policy version and hash beside it. A reported
  scan has no workspace, so fixes and re-scans are refused for it; decisions work as usual.
* **Repositories from Git** (`gitrepos.py`): https clones to allowed hosts with a hardened git environment (no user or
  system config, no prompts, no hooks, `core.symlinks=false`, `protocol.allow=never` except https, a timeout, size
  limits); `CG_GIT_TOKEN` is injected as an HTTP header for its host only, per command. Branch comparison resolves both
  refs to commits (refs are validated: no leading `-`, no ranges) and diffs the head against their merge-base.
* **Per-repository exclusions** (`.contextguard.yml`, `exclude_paths`): read from the *base* tree for diffs, so a change
  cannot exclude its own code; every scan reports how many files were excluded and by which pattern.

## 10. API summary

`GET /health` and `/api/health`, `/api/meta`, `/api/repos`, `POST /api/repos/upload?name=` (zip body), `POST /api/repos/git`
(admin), `POST /api/repos/{name}/fetch`, `GET /api/repos/{name}/branches`, `/api/patches[/{name}]`,
`POST /api/scans/full`, `POST /api/scans/diff`, `GET /api/scans[/{id}]`, `POST /api/scans/{id}/rescan`,
`GET /api/scans/{id}/gate`, `/workspace-patch`, `/report/{sarif|pr-comment|traceability}`,
`GET /api/scans/{id}/findings/{fp}` with `/explain`, `POST .../fix`, `.../verify`, `.../apply`, `.../decisions`,
`POST /api/auth/login`, `/api/auth/logout`, `/api/auth/password`, `GET /api/auth/me`, `GET|POST /api/users`,
`POST /api/users/{username}` (admin), `GET|POST /api/tokens`, `POST /api/tokens/{id}/revoke` (admin),
`GET /api/decisions/export?repo=`, `GET|POST /api/ci/results`, `GET /api/decisions`, `POST /api/decisions/{id}/approvals`, `/api/decisions/review-queue`, `/api/decisions/{id}/history`,
`GET /api/audit`, `GET /api/audit/verify`,
`GET /api/pipeline/run` (SSE). Every `/api/v1/...` path is an alias of `/api/...`. The interactive OpenAPI docs are at `/docs`.
Scripts authenticate with `Authorization: Bearer cgt_...` (an API token) instead of the session cookie.

## 11. Testing

* `code/test/`: pytest, offline (also inside the Docker image with `--network=none`). The suite covers:
  * analyzer unit tests and the full scan against ground truth;
  * diff/context classification and git isolation of the engine's own git calls;
  * memory rules (append-only, expiry, conflict, scope, no auto-suppression) and maker ≠ checker;
  * the hash-chained audit log (tampering, deletion and reordering are detected);
  * the INCOMPLETE gate, the policy version and per-repository exclusions;
  * remediation and gate, the patch applier and the API flow;
  * git hooks, with real pushes to a bare remote;
  * login and roles: every route needs a session, role limits, identity taken from the session, lockout, session
    expiry on sign-out / password change / disabling, cross-origin refusal, first-admin bootstrap, CLI user commands;
  * repositories from Git and CI (`test_git_and_ci.py`): URL and ref rules, clone/fetch/branch comparison against a
    real local remote, hardening (symlinks, token never stored), API tokens (hash only, role cap, revoke, expiry,
    disabled account), CI result ingestion and validation, and the workflow's own commands against a live server;
  * `test_atlas_archive.py`: three end-to-end scenarios on an external FastAPI service. It runs only when that service's
    zip is placed in `repo-archives/` (see its README) and is skipped otherwise.
* `code/test/e2e/`: Playwright tests that drive the real UI: full scan with a verified fix, all 7 statuses on the
  synthetic fixture, maker ≠ checker, cloning from Git with fetch and branch comparison, an API token reporting a pull
  request to CI results, the pipeline, plus the archive scenarios when the archive is present.
* `code/integrations/vscode/test/`: unit tests of the extension logic, an activation test with a mocked VS Code API and a
  contract test that runs the real engine.
* `python -m contextguard evaluate` regenerates `docs/evaluation/` (precision/recall, status accuracy, memory checks,
  remediation outcomes, pipeline run, Bandit baseline).
* CI (`.github/workflows/ci.yml`) runs all of the above on pull requests and on demand, and builds the Docker image.

## 12. Limitations

* **The expected results are our own.** There is no independent answer key: the ground-truth files in
  `code/src/contextguard/data/ground_truth/` come from manual review. Perfect scores show the design works end to end on this data, not real-world accuracy.
  Expect lower precision and recall on unseen code.
* Deep data-flow analysis is implemented for **Python (Flask and FastAPI routes)** only. JS, Java and Go use pattern rules without
  reachability. IaC rules cover common misconfigurations, not full Terraform semantics.
* Taint tracking is intra-procedural with inter-procedural *reachability*. It does not track taint through object fields,
  containers or framework magic beyond the common request APIs.
* The SCA advisory snapshot is small and static; production use needs a synced OSV/NVD mirror.
* Exploit probes exist for five vulnerability classes; the other fixes are verified by re-scan and tests only. Hard-coded
  credential tables get guidance (rotate, then load from the environment), not an automatic patch.
* Fixers are template-based and refuse complex cases rather than guessing.
* Accounts are local to ContextGuard (username and password). Single sign-on (OIDC) and multi-factor authentication are
  not built in; for a company, connect the same roles to the identity provider. Serve the dashboard over HTTPS when it
  is shared.
* Login lockout is per account; there is no rate limit per client address, so put a reverse proxy with rate limiting
  in front of an internet-facing deployment.
* Fix verification runs the scanned repository's tests inside the server's container. Only admins can add
  repositories, but untrusted code should be verified in a separate sandbox.
* Repositories from Git are fetched on request (**Fetch latest**) or seen through CI reports; there is no webhook or
  GitHub App, one tracked branch per repository, and one `CG_GIT_TOKEN` per server. The CI connection needs the
  dashboard to be reachable from the runner (HTTPS or a self-hosted runner).
* The hash chain detects tampering after the fact; it does not prevent it. For strong guarantees, ship the latest hash to
  a separate system (e.g. with each deployment manifest).
* The VS Code extension is covered by unit, mocked-API and engine-contract tests, not by tests inside a real VS Code
  instance.

## 13. Future work

* Language servers / tree-sitter for JS/TS and Java data flow; a framework model for Django.
* An OSV mirror with scheduled updates; licence compliance checks.
* LLM-assisted fix generation *behind* the same verification harness (the LLM proposes, the harness decides).
* Decision-memory analytics: reviewer agreement, decay of acceptance over time, organisation-wide pattern sharing with
  scope controls.
* Single sign-on (OIDC) mapped onto the existing roles, multi-factor authentication, and per-repository permissions.
* A GitHub App: webhooks instead of **Fetch latest**, per-installation tokens instead of `CG_GIT_TOKEN`, and check runs
  written by the dashboard.
