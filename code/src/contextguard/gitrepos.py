"""Repositories the website clones from a Git host and keeps up to date (Add from Git, Fetch latest, branches).

Safety rules for code the server did not write:
* only https:// URLs to an allowed host (CG_GIT_HOSTS, default github.com, gitlab.com, bitbucket.org; "*" = any host),
  no credentials in the URL, no other protocols (ssh, git, file, ext);
* private repositories: a read-only token in CG_GIT_TOKEN on the server, sent only to CG_GIT_TOKEN_HOST (default
  github.com) as an HTTP header for the one git command - it is never written to .git/config, a URL or the database;
* the user's and system's git configuration is ignored, git never prompts, symbolic links are checked out as plain
  files (core.symlinks=false), hooks never run, and every command has a time limit (CG_GIT_TIMEOUT, default 300 s);
* refs typed into the website are checked (no options, no ranges) and resolved to commits before use.
CG_GIT_ALLOW_LOCAL=1 also accepts local paths (tests, an air-gapped mirror on the server).
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import re
import secrets
import shutil
import subprocess
import urllib.parse

from .diffparse import git_env

DEFAULT_HOSTS = "github.com,gitlab.com,bitbucket.org"
REF_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*@\{)[\w./~^-]{1,200}$")
_PATH_RE = re.compile(r"^(/[\w.~-]+){2,6}/?$")
SYNC_FILE = "contextguard-synced"
MAX_FILES = 20000


def available() -> bool:
    return shutil.which("git") is not None


def allowed_hosts() -> set[str]:
    return {h.strip().lower() for h in (os.environ.get("CG_GIT_HOSTS") or DEFAULT_HOSTS).split(",") if h.strip()}


def local_allowed() -> bool:
    return (os.environ.get("CG_GIT_ALLOW_LOCAL") or "").lower() in ("1", "true", "yes", "on")


def timeout() -> int:
    return int(os.environ.get("CG_GIT_TIMEOUT") or "300")


def check_ref(ref: str) -> str:
    if not isinstance(ref, str) or not REF_RE.match(ref):
        raise ValueError(f"not a valid branch or commit: {str(ref)[:80]!r}")
    return ref


def check_url(url: str) -> str:
    url = (url or "").strip()
    if local_allowed() and (url.startswith("file://") or os.path.isabs(url)):
        path = url[len("file://"):] if url.startswith("file://") else url
        if not os.path.isdir(path):
            raise ValueError(f"local repository not found: {path}")
        return url
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https":
        raise ValueError("use an https:// URL (e.g. https://github.com/owner/repo.git); ssh and other protocols are not used")
    if p.username or p.password or "@" in p.netloc:
        raise ValueError("do not put credentials in the URL; for private repositories set CG_GIT_TOKEN on the server")
    if p.query or p.fragment:
        raise ValueError("the URL must not have a query string or fragment")
    host = (p.hostname or "").lower()
    hosts = allowed_hosts()
    if "*" not in hosts and host not in hosts:
        raise ValueError(f"host '{host}' is not allowed; allowed: {', '.join(sorted(hosts))} (CG_GIT_HOSTS)")
    if p.port not in (None, 443) or not _PATH_RE.match(p.path):
        raise ValueError("expected a repository URL like https://github.com/owner/repo.git")
    return url.rstrip("/")


def name_from_url(url: str) -> str:
    last = url.rstrip("/").split("/")[-1]
    last = last[:-4] if last.endswith(".git") else last
    return re.sub(r"[^A-Za-z0-9._-]", "-", last).lstrip("._-")[:64] or "repository"


def _host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower() if url.startswith("https://") else ""


def _env(url: str | None = None) -> dict:
    env = git_env()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_LFS_SKIP_SMUDGE": "1"})
    cfg = [("core.symlinks", "false"), ("core.hooksPath", os.devnull), ("credential.helper", ""),
           ("protocol.allow", "never"), ("protocol.https.allow", "always")]
    if local_allowed():
        cfg.append(("protocol.file.allow", "always"))
    token = os.environ.get("CG_GIT_TOKEN") or ""
    token_host = (os.environ.get("CG_GIT_TOKEN_HOST") or "github.com").lower()
    if token and url and _host_of(url) == token_host:
        user = os.environ.get("CG_GIT_TOKEN_USER") or "x-access-token"
        basic = base64.b64encode(f"{user}:{token}".encode()).decode()
        cfg.append((f"http.https://{token_host}/.extraHeader", f"Authorization: Basic {basic}"))
    env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = k, v
    return env


def _git(args: list[str], cwd: str | None = None, url: str | None = None, plain: bool = False) -> str:
    """Run git with the hardened environment, or (plain=True, read-only commands on a developer's own checkout) with
    their normal git configuration."""
    try:
        p = subprocess.run(["git", *args], cwd=cwd, env=git_env() if plain else _env(url), capture_output=True, text=True, timeout=timeout(), check=False)
    except subprocess.TimeoutExpired:
        raise ValueError(f"git {args[0]} took longer than {timeout()} s (CG_GIT_TIMEOUT)") from None
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip().splitlines()
        token = os.environ.get("CG_GIT_TOKEN")
        text = " ".join(msg[-3:])[:400]
        if token:
            text = text.replace(token, "***")
        raise ValueError(f"git {args[0]} failed: {text}")
    return p.stdout


def _mark_synced(path: str) -> None:
    with open(os.path.join(path, ".git", SYNC_FILE), "w", encoding="utf-8") as fh:
        fh.write(dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))


def _check_size(path: str, max_mb: int) -> None:
    files, total = 0, 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            files += 1
            total += os.path.getsize(os.path.join(dirpath, fn)) if not os.path.islink(os.path.join(dirpath, fn)) else 0
    if files > MAX_FILES:
        raise ValueError(f"repository has more than {MAX_FILES} files")
    if total > max_mb * 1024 * 1024:
        raise ValueError(f"repository working tree is larger than {max_mb} MB")


def clone(url: str, dest: str, branch: str | None = None, max_mb: int = 200) -> None:
    if not available():
        raise ValueError("git is not installed on the server")
    url = check_url(url)
    if branch:
        check_ref(branch)
    tmp = f"{dest}.tmp-{secrets.token_hex(3)}"
    try:
        _git(["clone", "--quiet", "--no-tags", *(["--branch", branch] if branch else []), "--", url, tmp], url=url)
        _check_size(tmp, max_mb)
        _mark_synced(tmp)
        os.replace(tmp, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def remote_url(path: str) -> str:
    return _git(["config", "--get", "remote.origin.url"], cwd=path).strip()


def info(path: str) -> dict:
    sha, subject, date = _git(["log", "-1", "--format=%H%x00%s%x00%cI"], cwd=path).strip().split("\x00")
    try:
        synced = open(os.path.join(path, ".git", SYNC_FILE), encoding="utf-8").read().strip()
    except OSError:
        synced = None
    return {"url": remote_url(path), "branch": _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=path).strip(),
            "head": {"sha": sha, "subject": subject[:200], "date": date}, "synced_at": synced}


def fetch(path: str) -> dict:
    """Bring the clone up to date with its remote: fetch every branch, reset the working tree to the tracked branch."""
    url = remote_url(path)
    before = _git(["rev-parse", "HEAD"], cwd=path).strip()
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=path).strip()
    _git(["fetch", "--quiet", "--prune", "--no-tags", "origin"], cwd=path, url=url)
    _git(["reset", "--quiet", "--hard", f"origin/{check_ref(branch)}"], cwd=path)
    _git(["clean", "-ffdxq"], cwd=path)
    after = _git(["rev-parse", "HEAD"], cwd=path).strip()
    new = int(_git(["rev-list", "--count", f"{before}..{after}"], cwd=path).strip() or 0) if before != after else 0
    _mark_synced(path)
    return {"before": before, "after": after, "new_commits": new, **info(path)}


def branches(path: str) -> list[dict]:
    out = []
    fmt = "%(refname:lstrip=3)%00%(objectname)%00%(committerdate:iso-strict)%00%(subject)"
    for line in _git(["for-each-ref", f"--format={fmt}", "--sort=-committerdate", "refs/remotes/origin"], cwd=path).splitlines():
        name, sha, date, subject = (line.split("\x00") + ["", "", ""])[:4]
        if name and name != "HEAD":
            out.append({"name": name, "ref": f"origin/{name}", "sha": sha, "date": date, "subject": subject[:200]})
    return out[:300]


def resolve(path: str, ref: str) -> str:
    """The commit a branch/tag/sha names (refused if it is not a plain ref)."""
    check_ref(ref)
    try:
        return _git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=path, plain=True).strip()
    except ValueError:
        raise ValueError(f"'{ref}' is not a branch or commit of this repository") from None


def merge_base(path: str, base: str, head: str) -> str:
    try:
        return _git(["merge-base", base, head], cwd=path, plain=True).strip()
    except ValueError:
        raise ValueError(f"'{base}' and '{head}' have no common history") from None
