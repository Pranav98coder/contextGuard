"""Scenario B: diff-based analysis, context expansion and status classification."""
import json
import os

import pytest
from conftest import PATCHES, SAMPLE, SRC

from contextguard.diffparse import apply_patch, copy_repo, parse_diff
from contextguard.diffscan import analyze_diff
from contextguard.groundtruth import match as _match

GT = json.load(open(os.path.join(SRC, "contextguard", "data", "ground_truth", "acme-orders.json")))["diff_scans"]


@pytest.fixture(scope="module")
def pr101(tmp_path_factory):
    d = tmp_path_factory.mktemp("pr101")
    patch = open(os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch")).read()
    base = copy_repo(SAMPLE, str(d / "base"))
    head = copy_repo(base, str(d / "head"))
    apply_patch(head, patch)
    return analyze_diff(base, head, patch)


def test_parse_diff_lines():
    d = parse_diff(open(os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch")).read())
    assert set(d) >= {"app.py", "db.py", "reports.py", "files.py", "requirements.txt"}
    assert 38 in d["app.py"].changed_head_lines  # decorator replaced


def test_every_status_is_correct(pr101):
    fs = [f.to_dict() for f in pr101["findings"]]
    for e in GT["pr-101-customer-lookup-and-discounts"]["expected"]:
        f = next((f for f in fs if _match(e, f)), None)
        assert f is not None, e
        assert f["status"] == e["status"], (e, f["status"], f["status_reason"])
        assert f["status_reason"]


def test_all_seven_statuses_demonstrated(pr101):
    assert {f.status for f in pr101["findings"]} == {
        "newly introduced", "modified", "exposed by the change", "pre-existing but relevant",
        "pre-existing and unrelated", "resolved", "likely non-actionable"}


def test_context_is_expanded_with_reasons(pr101):
    items = pr101["context"]["items"]
    kinds = {i["kind"] for i in items}
    assert {"change", "enclosing", "data_flow", "auth_control", "caller", "callee", "configuration", "app_config",
            "dependency", "api_contract", "test"} <= kinds
    assert all(i["reason"] for i in items)
    removed = next(i for i in items if i["symbol"] == "auth.admin_required")
    assert "REMOVED" in removed["reason"]
    evalf = next(i for i in items if i["symbol"] == "utils.calc.evaluate")
    assert "eval" in evalf["reason"]


def test_context_is_not_a_full_scan(pr101):
    skipped = {s["kind"] for s in pr101["context"]["skipped"]}
    assert "iac" in skipped and "consumer" in skipped
    scope = set(pr101["meta"]["scope_files"])
    assert "terraform/main.tf" not in scope and "static/app.js" not in scope and "notifications.py" not in scope
    assert pr101["context"]["stats"]["lines_selected"] < pr101["context"]["stats"]["repo_lines"]


def test_undocumented_endpoint_noted(pr101):
    assert any("/api/pricing/discount" in n and "not declared" in n for n in pr101["context"]["notes"])


def test_builtin_patch_applier_matches_git_and_blocks_escape(tmp_path):
    import shutil as _sh
    import pytest as _pt
    from contextguard.diffparse import apply_patch, apply_patch_python, copy_repo
    from contextguard.settings import SAMPLES_DIR
    import os as _os
    repo = _os.path.join(SAMPLES_DIR, "repos", "acme-orders")
    patch = open(_os.path.join(SAMPLES_DIR, "patches", "pr-101-customer-lookup-and-discounts.patch")).read()
    a, b = copy_repo(repo, str(tmp_path / "a")), copy_repo(repo, str(tmp_path / "b"))
    apply_patch_python(a, patch)
    if _sh.which("git"):
        apply_patch(b, patch)
        for rel in ("app.py", "db.py", "files.py", "requirements.txt", "openapi.yaml"):
            assert open(_os.path.join(a, rel)).read() == open(_os.path.join(b, rel)).read()
    assert "def find_customer" in open(_os.path.join(a, "db.py")).read()
    evil = "diff --git a/../evil.py b/../evil.py\n--- a/../evil.py\n+++ b/../evil.py\n@@ -0,0 +1 @@\n+x = 1\n"
    with _pt.raises(ValueError):
        apply_patch(a, evil)
    assert not (tmp_path / "evil.py").exists()


def test_patch_applies_inside_a_workspace_nested_in_another_git_repo(tmp_path, monkeypatch):
    """Scan workspaces of the git hooks live inside the developer's repository (.contextguard/data); git must not
    discover that outer repository, and GIT_* variables set by a calling git hook must not redirect it."""
    import shutil as _sh
    import subprocess as _sp
    if _sh.which("git") is None:
        pytest.skip("git not installed")
    outer = tmp_path / "outer"
    outer.mkdir()
    _sp.run(["git", "init", "-q"], cwd=outer, check=True)
    tree = copy_repo(SAMPLE, str(outer / ".contextguard" / "data" / "ws" / "head"))
    patch = open(os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch")).read()
    apply_patch(tree, patch)  # nested in the outer repository
    assert "def find_customer" in open(os.path.join(tree, "db.py")).read()
    tree2 = copy_repo(SAMPLE, str(tmp_path / "plain" / "head"))
    monkeypatch.setenv("GIT_WORK_TREE", str(outer))  # as if called from a hook with these set
    monkeypatch.setenv("GIT_DIR", str(outer / ".git"))
    apply_patch(tree2, patch)
    assert "def find_customer" in open(os.path.join(tree2, "db.py")).read()
    assert not (outer / "db.py").exists()
