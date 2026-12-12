# ContextGuard for VS Code

Shows ContextGuard's context-aware security findings for **your change** inside the editor, and offers fixes that
are verified before they touch your code. It pairs with the ContextGuard **pre-push hook**: VS Code has no
"before push" event, so the hook does the blocking and this extension does the showing.

## What you get

| Feature | How it works |
|---|---|
| Squiggles and Problems panel | Findings your change introduced, modified, exposed or made relevant are **errors** (critical/high) or **warnings**. Old, unrelated findings are faint **hints**. Findings that block the gate are marked `[blocks the gate]`. |
| Status bar | `gate passed`, `N blocking` or `incomplete` (an analyzer failed). Click it to scan again. |
| **ContextGuard: Scan my changes** | Scans your working tree (committed and uncommitted changes to tracked files) against the point where your branch left `contextguard.baseRef`. |
| Quick fix (lightbulb) | *Propose a verified fix*: the engine proposes a patch and verifies it on a throw-away copy (re-scan, your tests, exploit probe). The diff is shown first; it is applied to the editor only if verified **and** the file is unchanged since the scan. Nothing is saved for you. |
| **ContextGuard: Install pre-push hook** | Runs `python -m contextguard install-hooks`. Every `git push`, from any terminal, is scanned; the result appears here automatically (the extension watches `.contextguard/last-scan.json`). |
| **ContextGuard: Open dashboard** | Opens the ContextGuard web UI (`contextguard.serverUrl`). |

## Setup

1. Clone the ContextGuard repository and install its requirements:
   `pip install -r code/requirements.txt -c code/constraints.txt`.
2. Install the extension: **Extensions → … → Install from VSIX…** and pick `contextguard.vsix`
   (built by `npm ci && npm run package` in this folder, or downloaded from the CI run's artifacts).
3. Settings:
   - `contextguard.enginePath`: the ContextGuard repository folder (the one that contains `code/src`)
   - `contextguard.python`: a Python with the requirements installed (default `python`)
   - `contextguard.baseRef`: the branch you compare against (default `origin/main`)
   - `contextguard.serverUrl`: the dashboard (default `http://localhost:8080`)
4. Run **ContextGuard: Install pre-push hook** once per repository.

State is kept per repository in `.contextguard/` (excluded from git through `.git/info/exclude`).

## Development

```bash
npm ci
npm test          # compiles, runs unit tests and a contract test against the real engine (needs python3 + git)
npm run package   # builds contextguard.vsix
```
