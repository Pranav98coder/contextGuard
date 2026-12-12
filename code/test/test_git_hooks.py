"""The pre-push hook, exercised with real `git push` to a bare remote."""
import json
import os
import shutil
import subprocess

import pytest
from conftest import PATCHES, SAMPLE

from contextguard import hooks

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
ID = ["-c", "user.name=Test Dev", "-c", "user.email=dev@example.invalid", "-c", "commit.gpgsign=false"]


def git(cwd, *args, check=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(["git", *ID, *args], cwd=cwd, capture_output=True, text=True, env=env)
    if check and r.returncode:
        raise AssertionError(f"git {' '.join(args)} failed:\n{r.stdout}\n{r.stderr}")
    return r


@pytest.fixture()
def work(tmp_path):
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(remote))
    w = tmp_path / "work"
    shutil.copytree(SAMPLE, w)
    git(w, "init", "-q", "-b", "main")
    git(w, "add", "-A")
    git(w, "commit", "-qm", "initial import")
    git(w, "remote", "add", "origin", str(remote))
    res = hooks.install(str(w))
    assert res == [{"hook": "pre-push", "path": res[0]["path"], "action": "installed"}]
    first = git(w, "push", "-u", "origin", "main")  # new remote, no origin/main yet: nothing to compare with
    assert "no common history" in first.stderr
    return w, remote


def _commit_patch(w, name, msg):
    git(w, "apply", os.path.join(PATCHES, f"{name}.patch"))
    git(w, "add", "-A")
    git(w, "commit", "-qm", msg)


def _remote_head(remote, ref="main"):
    return git(remote, "rev-parse", ref).stdout.strip()


def test_risky_push_is_blocked_and_result_written_for_the_editor(work):
    w, remote = work
    before = _remote_head(remote)
    _commit_patch(w, "pr-101-customer-lookup-and-discounts", "customer lookup and discounts")
    r = git(w, "push", "origin", "main", check=False)
    assert r.returncode != 0, r.stderr
    assert "BLOCKED by the policy gate" in r.stderr and "PY-SQLI" in r.stdout
    assert _remote_head(remote) == before  # nothing reached the remote
    scan = json.load(open(w / ".contextguard" / "last-scan.json"))
    assert scan["mode"] == "diff" and not scan["gate"]["passed"]
    assert {"db.py:49", "app.py:39"} <= {b["location"] for b in scan["gate"]["blocking"]}
    assert git(w, "status", "--porcelain").stdout == ""  # .contextguard/ is excluded locally, never committed


def test_safe_change_on_a_new_branch_is_scanned_and_pushed(work):
    w, remote = work
    git(w, "checkout", "-qb", "docs-update")
    (w / "README.md").write_text((w / "README.md").read_text() + "\nSupport: see the team wiki.\n")
    git(w, "commit", "-qam", "docs: support note")
    r = git(w, "push", "-u", "origin", "docs-update", check=False)
    assert r.returncode == 0, r.stderr
    assert "scanning refs/heads/docs-update" in r.stderr and "PASSED" in r.stdout
    assert _remote_head(remote, "docs-update") == git(w, "rev-parse", "HEAD").stdout.strip()
    d = git(w, "push", "origin", "--delete", "docs-update", check=False)  # deletions are not scanned
    assert d.returncode == 0 and "scanning" not in d.stderr


def test_tool_failure_never_locks_the_developer_out(work):
    w, remote = work
    hooks.install(str(w), python="/nonexistent/python3")  # our own hook: updated in place
    _commit_patch(w, "pr-101-customer-lookup-and-discounts", "customer lookup and discounts")
    r = git(w, "push", "origin", "main", check=False)
    assert r.returncode == 0 and "could not run" in r.stderr
    assert _remote_head(remote) == git(w, "rev-parse", "HEAD").stdout.strip()


def test_foreign_hook_is_not_overwritten_without_force(tmp_path):
    w = tmp_path / "r"
    w.mkdir()
    git(w, "init", "-q")
    hook = w / ".git" / "hooks" / "pre-push"
    hook.write_text("#!/bin/sh\necho team hook\n")
    assert hooks.install(str(w))[0]["action"] == "refused"
    assert hook.read_text() == "#!/bin/sh\necho team hook\n"
    assert hooks.install(str(w), force=True)[0]["action"].startswith("replaced")
    assert (w / ".git" / "hooks" / "pre-push.before-contextguard").read_text() == "#!/bin/sh\necho team hook\n"
    assert hooks.MARKER in hook.read_text() and os.access(hook, os.X_OK)
    assert ".contextguard/" in (w / ".git" / "info" / "exclude").read_text().split()


def test_cli_install_and_fix_json(work, monkeypatch, capsys):
    """`fix` returns before/after contents so an editor can apply only onto an unchanged file."""
    from contextguard import cli
    w, remote = work
    assert cli.main(["install-hooks", str(w), "--pre-commit"]) == 0
    assert hooks.MARKER in (w / ".git" / "hooks" / "pre-commit").read_text()
    git(w, "apply", os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch"))
    git(w, "add", "-A")
    blocked = git(w, "commit", "-qm", "customer lookup and discounts", check=False)  # pre-commit scans staged changes
    assert blocked.returncode != 0 and "commit BLOCKED" in blocked.stderr
    git(w, "commit", "--no-verify", "-qm", "customer lookup and discounts")
    git(w, "push", "origin", "main", check=False)
    scan = json.load(open(w / ".contextguard" / "last-scan.json"))
    fp = next(b["fingerprint"] for b in scan["gate"]["blocking"] if b["location"] == "db.py:49")
    monkeypatch.setenv("CG_DATA_DIR", str(w / ".contextguard" / "data"))
    import contextguard.service as service
    monkeypatch.setattr(service, "DATA_DIR", str(w / ".contextguard" / "data"))
    capsys.readouterr()
    assert cli.main(["fix", scan["id"], fp]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"] and out["fixable"] and "db.py" in out["files"]
    assert out["files"]["db.py"]["before"] == (w / "db.py").read_text()
    assert "?" in out["files"]["db.py"]["after"] and out["patch"].startswith("---")


def test_workspaces_are_pruned_when_capped(tmp_path, monkeypatch):
    import contextguard.service as service
    monkeypatch.setattr(service, "MAX_WORKSPACES", 2)
    svc = service.Service(data_dir=str(tmp_path))
    for _ in range(4):
        svc.scan_diff("acme-orders", patch_name="pr-102-invoices")
    assert len(os.listdir(tmp_path / "workspaces")) == 2
