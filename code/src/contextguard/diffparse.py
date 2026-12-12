"""Unified diff parsing and workspace preparation (base/head trees)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FileDiff:
    path: str
    old_path: str
    status: str = "modified"  # added | deleted | modified | renamed
    added: set[int] = field(default_factory=set)      # head line numbers
    removed: set[int] = field(default_factory=set)    # base line numbers
    deletion_anchors: set[int] = field(default_factory=set)  # head lines where deletions happened
    hunks: list[dict] = field(default_factory=list)

    @property
    def changed_head_lines(self) -> set[int]:
        return self.added | self.deletion_anchors

    def to_dict(self):
        return {"path": self.path, "old_path": self.old_path, "status": self.status, "added": len(self.added),
                "removed": len(self.removed), "hunks": self.hunks}


def parse_diff(text: str) -> dict[str, FileDiff]:
    files: dict[str, FileDiff] = {}
    cur: FileDiff | None = None
    old_ln = new_ln = 0
    hunk = None
    for line in text.splitlines():
        if line.startswith("diff --git"):
            m = re.match(r"diff --git a/(.+?) b/(.+)$", line)
            cur = FileDiff(path=m.group(2), old_path=m.group(1)) if m else None
            if cur:
                files[cur.path] = cur
            hunk = None
            continue
        if line.startswith("--- "):
            if cur is None:  # plain diff without 'diff --git' header
                cur = FileDiff(path="", old_path=line[4:].split("\t")[0].removeprefix("a/"))
            if line.startswith("--- /dev/null"):
                cur.status = "added"
            continue
        if line.startswith("+++ "):
            target = line[4:].split("\t")[0]
            if target == "/dev/null":
                cur.status = "deleted"
            elif not cur.path:
                cur.path = target.removeprefix("b/")
                files[cur.path] = cur
            continue
        if line.startswith(("new file mode",)) and cur:
            cur.status = "added"
            continue
        if line.startswith(("deleted file mode",)) and cur:
            cur.status = "deleted"
            continue
        if line.startswith("rename from") and cur:
            cur.status = "renamed"
            continue
        m = HUNK_RE.match(line)
        if m and cur:
            old_ln, new_ln = int(m.group(1)), int(m.group(3))
            hunk = {"base_start": old_ln, "base_len": int(m.group(2) or 1), "head_start": new_ln,
                    "head_len": int(m.group(4) or 1), "lines": []}
            cur.hunks.append(hunk)
            continue
        if hunk is None or cur is None:
            continue
        if line.startswith("+"):
            cur.added.add(new_ln)
            hunk["lines"].append(line)
            new_ln += 1
        elif line.startswith("-"):
            cur.removed.add(old_ln)
            cur.deletion_anchors.add(max(new_ln, 1))
            hunk["lines"].append(line)
            old_ln += 1
        elif line.startswith("\\"):
            continue
        else:
            hunk["lines"].append(line)
            old_ln += 1
            new_ln += 1
    return files


def _copytree(src: str, dst: str) -> None:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "node_modules", "*.pyc"),
                    dirs_exist_ok=True)


def copy_repo(src: str, dst: str) -> str:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    _copytree(src, dst)
    return dst


def git_env(ceiling: str | None = None) -> dict:
    """Environment for the engine's own git calls. Variables a calling git process sets for its hooks (GIT_DIR,
    GIT_INDEX_FILE, GIT_WORK_TREE, ...) are dropped so they cannot redirect these commands to another repository.
    With `ceiling`, git stops looking for a repository above that folder: a scan workspace that happens to live
    inside a repository (e.g. .contextguard/data of the hooks) is then treated as a plain directory."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if ceiling:
        env["GIT_CEILING_DIRECTORIES"] = ceiling
    return env


def apply_patch(tree: str, patch_text: str) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as fh:
        fh.write(patch_text if patch_text.endswith("\n") else patch_text + "\n")
        pf = fh.name
    try:
        for fd in parse_diff(patch_text).values():  # refuse paths that escape the workspace before any tool runs
            if fd.path and fd.path != "/dev/null":
                _safe_target(tree, fd.path)
            if fd.old_path and fd.old_path != "/dev/null":
                _safe_target(tree, fd.old_path)
        if shutil.which("git") is None:  # minimal containers: fall back to the built-in applier
            apply_patch_python(tree, patch_text)
            return
        tree_abs = os.path.abspath(tree)
        proc = subprocess.run(["git", "apply", "--whitespace=nowarn", pf], cwd=tree_abs, env=git_env(os.path.dirname(tree_abs)),
                              capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise ValueError(f"Patch does not apply to the repository: {proc.stderr.strip()[:400]}")
    finally:
        os.unlink(pf)


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _safe_target(tree: str, rel: str) -> str:
    root = os.path.realpath(tree)
    path = os.path.realpath(os.path.join(root, rel))
    if not (path == root or path.startswith(root + os.sep)):
        raise ValueError(f"Patch path escapes the repository: {rel}")
    return path


def apply_patch_python(tree: str, patch_text: str) -> None:
    """Pure-Python unified-diff applier (exact context match with offset search). Used when git is absent."""
    lines = patch_text.splitlines(keepends=True)
    i, n = 0, len(lines)
    while i < n:
        if not lines[i].startswith("--- "):
            i += 1
            continue
        old_name = lines[i][4:].strip().split("\t")[0]
        new_name = lines[i + 1][4:].strip().split("\t")[0] if i + 1 < n else ""
        i += 2
        strip = lambda name: name[2:] if name[:2] in ("a/", "b/") else name
        deleted = new_name == "/dev/null"
        created = old_name == "/dev/null"
        rel = strip(old_name if deleted else new_name)
        path = _safe_target(tree, rel)
        src = [] if created else open(path, encoding="utf-8").read().splitlines(keepends=True)
        out, pos = [], 0
        while i < n and lines[i].startswith("@@"):
            m = _HUNK.match(lines[i])
            if not m:
                raise ValueError(f"Malformed hunk header: {lines[i].strip()}")
            i += 1
            old_blk, new_blk = [], []
            want_old = int(m.group(2)) if m.group(2) is not None else 1
            want_new = int(m.group(4)) if m.group(4) is not None else 1
            seen_old = seen_new = 0
            while i < n and (seen_old < want_old or seen_new < want_new or lines[i].startswith("\\")) and (lines[i][:1] in (" ", "+", "-", "\\") or lines[i] in ("\n", "\r\n")) \
                    and not lines[i].startswith(("--- ", "+++ ")):
                tag, body = lines[i][:1], lines[i][1:]
                if lines[i] in ("\n", "\r\n"):  # blank context line whose leading space was stripped (as git accepts)
                    tag, body = " ", "\n"
                if tag == "\\":  # "\ No newline at end of file"
                    for blk in (old_blk, new_blk):
                        if blk and blk[-1].endswith("\n"):
                            blk[-1] = blk[-1][:-1]
                elif tag == " ":
                    old_blk.append(body); new_blk.append(body); seen_old += 1; seen_new += 1
                elif tag == "-":
                    old_blk.append(body); seen_old += 1
                else:
                    new_blk.append(body); seen_new += 1
                i += 1
            want = max(int(m.group(1)) - 1, 0)
            start = None
            for delta in range(0, len(src) + 1):
                for cand in (want + delta, want - delta):
                    if pos <= cand <= len(src) - len(old_blk) and src[cand:cand + len(old_blk)] == old_blk:
                        start = cand
                        break
                if start is not None:
                    break
            if start is None:
                raise ValueError(f"Patch does not apply to the repository: hunk at {rel}:{want + 1} does not match")
            out.extend(src[pos:start]); out.extend(new_blk)
            pos = start + len(old_blk)
        out.extend(src[pos:])
        if deleted:
            os.remove(path)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(out)


def git_export(repo: str, ref: str, dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    archive = subprocess.run(["git", "-C", repo, "archive", "--format=tar", ref], capture_output=True, check=True, env=git_env())
    subprocess.run(["tar", "-x", "-C", dst], input=archive.stdout, check=True)


def git_diff(repo: str, base: str, head: str | None = None, staged: bool = False) -> str:
    args = ["git", "-C", repo, "diff", "--no-color"]
    args += ["--cached"] if staged else [base] + ([head] if head else [])
    return subprocess.run(args, capture_output=True, text=True, check=True, env=git_env()).stdout


def make_patch(base: str, head: str) -> str:
    """git-style unified diff between two trees (used to re-analyse a remediated workspace)."""
    import difflib
    from .pyindex import iter_repo_files
    files = sorted(set(iter_repo_files(base)) | set(iter_repo_files(head)))
    out = []
    for rel in files:
        a, b = os.path.join(base, rel), os.path.join(head, rel)
        try:
            at = open(a, encoding="utf-8").read().splitlines(keepends=True) if os.path.exists(a) else []
            bt = open(b, encoding="utf-8").read().splitlines(keepends=True) if os.path.exists(b) else []
        except UnicodeDecodeError:
            continue
        if at == bt:
            continue
        out.append(f"diff --git a/{rel} b/{rel}\n")
        if not at:
            out.append("new file mode 100644\n")
        if not bt:
            out.append("deleted file mode 100644\n")
        for line in difflib.unified_diff(at, bt, "/dev/null" if not at else f"a/{rel}", "/dev/null" if not bt else f"b/{rel}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)
