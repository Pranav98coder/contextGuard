"""git hooks: scan what leaves the developer's machine with the same engine and policy as CI.

* pre-push scans exactly the commits being pushed (remote tip .. local tip; for a new branch, its merge-base with
  the configured base, default origin/main). Exit code 2 from the scan (gate FAILED or INCOMPLETE) blocks the push.
  If the scan itself cannot run, the push is allowed with a warning: CI still checks the pull request, and a tool
  failure never locks a developer out. `git push --no-verify` skips the hook in an emergency.
* pre-commit (optional) scans the staged changes.

Both write the scan to .contextguard/last-scan.json, which the VS Code extension watches. The .contextguard/ folder
is added to .git/info/exclude, so the project's .gitignore is not touched. A hook that ContextGuard did not write
is never overwritten unless --force is given, and then it is backed up first.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

MARKER = "# contextguard-hook v1"
SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_COMMON = r'''#!/bin/sh
{marker} ({kind}) - installed by `python -m contextguard install-hooks`; reinstall to update.
CG_PYTHON={python}
CG_SRC={src}
CG_BASE={base}
ROOT=$(git rev-parse --show-toplevel) || exit 0
OUT="$ROOT/.contextguard"
mkdir -p "$OUT"
cg_scan() {{
  # run from the engine's own folder so nothing in the scanned repository can shadow a Python module
  (cd "$CG_SRC" && PYTHONPATH="$CG_SRC${{PYTHONPATH:+{sep}$PYTHONPATH}}" CG_DATA_DIR="$OUT/data" CG_REPO_ARCHIVES_DIR=off \
    CG_MAX_WORKSPACES=5 CG_LLM_PROVIDER=none "$CG_PYTHON" -m contextguard diff "$ROOT" "$@" \
    --json "$OUT/last-scan.json" --limit 15 </dev/null)
}}
'''

PRE_PUSH = _COMMON + r'''zero=0000000000000000000000000000000000000000
blocked=0
while read -r local_ref local_sha remote_ref remote_sha; do
  [ -z "$local_sha" ] && continue
  [ "$local_sha" = "$zero" ] && continue                      # deleting a remote branch: nothing to scan
  base=""
  if [ "$remote_sha" != "$zero" ] && git cat-file -e "$remote_sha^{{commit}}" 2>/dev/null; then
    base="$remote_sha"                                         # update: scan what the remote does not have yet
  else
    base=$(git merge-base "$local_sha" "$CG_BASE" 2>/dev/null)  # new branch: scan since it left the base branch
  fi
  if [ -z "$base" ]; then
    echo "contextguard: no common history with $CG_BASE for $local_ref; not scanned here (CI will scan the pull request)" >&2
    continue
  fi
  [ "$base" = "$local_sha" ] && continue
  echo "contextguard: scanning $local_ref ($(git rev-parse --short "$base")..$(git rev-parse --short "$local_sha"))" >&2
  cg_scan --base "$base" --head "$local_sha"
  rc=$?
  if [ "$rc" -eq 2 ]; then
    blocked=1
    echo "contextguard: push of $local_ref BLOCKED by the policy gate. Fix the findings above (VS Code shows them" >&2
    echo "  inline), or get a decision approved by a second reviewer. Emergency bypass: git push --no-verify" >&2
  elif [ "$rc" -ne 0 ]; then
    echo "contextguard: the scan could not run (exit $rc); push allowed - CI will check the pull request" >&2
  fi
done
exit $blocked
'''

PRE_COMMIT = _COMMON + r'''git diff --cached --quiet && exit 0
cg_scan --staged
rc=$?
if [ "$rc" -eq 2 ]; then
  echo "contextguard: commit BLOCKED by the policy gate (bypass: git commit --no-verify)" >&2
  exit 1
elif [ "$rc" -ne 0 ]; then
  echo "contextguard: the scan could not run (exit $rc); commit allowed" >&2
fi
exit 0
'''

TEMPLATES = {"pre-push": PRE_PUSH, "pre-commit": PRE_COMMIT}


def _sq(s: str) -> str:
    """Single-quote for sh."""
    return "'" + s.replace("'", "'\"'\"'") + "'"


def render(kind: str, python: str | None = None, src: str | None = None, base: str = "origin/main") -> str:
    return TEMPLATES[kind].format(marker=MARKER, kind=kind, python=_sq(python or sys.executable), src=_sq(src or SRC_DIR),
                                  base=_sq(base), sep=os.pathsep)


def _git(repo: str, *args: str) -> str:
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


def _abs(repo: str, p: str) -> str:
    return p if os.path.isabs(p) else os.path.join(repo, p)


def install(repo: str = ".", kinds: tuple[str, ...] = ("pre-push",), base: str = "origin/main", force: bool = False,
            python: str | None = None, src: str | None = None) -> list[dict]:
    """Install the hooks into `repo` (respects core.hooksPath). Returns one entry per hook: path and action."""
    repo = _git(repo, "rev-parse", "--show-toplevel")
    hooks_dir = _abs(repo, _git(repo, "rev-parse", "--git-path", "hooks"))
    os.makedirs(hooks_dir, exist_ok=True)
    out = []
    for kind in kinds:
        path = os.path.join(hooks_dir, kind)
        action = "installed"
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                ours = MARKER in fh.read()
            if ours:
                action = "updated"
            elif not force:
                out.append({"hook": kind, "path": path, "action": "refused",
                            "reason": "an existing hook was not written by ContextGuard; re-run with --force to back it up and replace it"})
                continue
            else:
                shutil.copy2(path, path + ".before-contextguard")
                action = "replaced (previous hook saved as " + kind + ".before-contextguard)"
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render(kind, python, src, base))
        os.chmod(path, 0o755)
        out.append({"hook": kind, "path": path, "action": action})
    exclude = _abs(repo, _git(repo, "rev-parse", "--git-path", "info/exclude"))
    os.makedirs(os.path.dirname(exclude), exist_ok=True)
    existing = open(exclude, encoding="utf-8").read() if os.path.exists(exclude) else ""
    if ".contextguard/" not in existing.split():
        with open(exclude, "a", encoding="utf-8") as fh:
            fh.write(("" if existing.endswith("\n") or not existing else "\n") + ".contextguard/\n")
    return out
