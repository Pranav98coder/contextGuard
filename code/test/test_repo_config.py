"""Per-repository exclusions (.contextguard.yml): transparent, and a change can never exclude its own code."""
import os
import shutil

import pytest
from conftest import PATCHES, SAMPLE

from contextguard.diffparse import apply_patch, copy_repo
from contextguard.diffscan import analyze_diff
from contextguard.engine import scan_files
from contextguard.pyindex import RepoIndex, is_excluded
from contextguard.reporting import pr_comment


def _repo(tmp_path, cfg=None):
    root = tmp_path / "repo"
    shutil.copytree(SAMPLE, root / "app")
    shutil.copytree(SAMPLE, root / "fixtures" / "vulnerable")
    if cfg is not None:
        (root / ".contextguard.yml").write_text(cfg)
    return root


def test_patterns():
    assert is_excluded("fixtures/vulnerable/db.py", ["fixtures/**"])
    assert is_excluded("a/b/c.py", ["a/*/c.py"]) and not is_excluded("app/db.py", ["fixtures/**"])


def test_excluded_paths_are_not_analysed_and_are_reported(tmp_path):
    root = _repo(tmp_path, "exclude_paths:\n  - fixtures/**   # deliberately vulnerable\n")
    fs, meta = scan_files(str(root))
    assert fs and not any(f.file.startswith("fixtures/") for f in fs)
    assert any(f.file == "app/db.py" for f in fs)
    assert meta["excluded"]["patterns"] == ["fixtures/**"] and meta["excluded"]["files"] > 10


@pytest.mark.parametrize("cfg", ["exclude_paths: fixtures/**\n", "exclude_paths:\n  - ''\n", "- just a list\n"])
def test_malformed_config_is_refused(tmp_path, cfg):
    root = _repo(tmp_path, cfg)
    with pytest.raises(ValueError, match="exclude_paths"):
        RepoIndex(str(root))


def test_a_change_cannot_exclude_its_own_code(tmp_path):
    """The PR adds an exclusion for the file it makes vulnerable: the base tree's (empty) config still applies."""
    base = copy_repo(SAMPLE, str(tmp_path / "base"))
    head = copy_repo(base, str(tmp_path / "head"))
    patch = open(os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch")).read()
    patch += ("diff --git a/.contextguard.yml b/.contextguard.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.contextguard.yml\n"
              "@@ -0,0 +1,2 @@\n+exclude_paths:\n+  - db.py\n")
    apply_patch(head, patch)
    assert os.path.exists(os.path.join(head, ".contextguard.yml"))
    r = analyze_diff(base, head, patch)
    assert any(f.file == "db.py" and f.rule_id == "PY-SQLI" and f.status == "newly introduced" for f in r["findings"])
    assert r["meta"]["repo_config_changed"] and r["meta"]["excluded"]["patterns"] == []
    scan = {"findings": [f.to_dict() for f in r["findings"]], "gate": {"passed": False, "summary": "FAILED", "blocking": []}, "meta": r["meta"]}
    assert "edits `.contextguard.yml`" in pr_comment(scan)


def test_exclusions_from_base_apply_to_the_change(tmp_path):
    root = _repo(tmp_path, "exclude_paths: ['fixtures/**']\n")
    base = copy_repo(str(root), str(tmp_path / "b"))
    head = copy_repo(base, str(tmp_path / "h"))
    patch = open(os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch")).read()
    fixture_patch = patch.replace("a/", "a/fixtures/vulnerable/").replace("b/", "b/fixtures/vulnerable/")
    apply_patch(head, fixture_patch)
    r = analyze_diff(base, head, fixture_patch)
    assert not any(f.file.startswith("fixtures/") for f in r["findings"])
    assert r["meta"]["excluded"]["files"] > 10 and not r["meta"]["repo_config_changed"]
