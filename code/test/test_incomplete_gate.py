"""INCOMPLETE gate: a crashed analyzer never turns into a silent pass."""
import pytest

from conftest import SAMPLE
from contextguard import engine, policy
from contextguard.analyzers import bandit_adapter, generic, iac


def _boom(*_a, **_k):
    raise RuntimeError("analyzer bug")


def test_crash_is_recorded_and_other_analyzers_still_run(monkeypatch):
    monkeypatch.setattr(iac, "analyze", _boom)
    fs, meta = engine.scan_files(SAMPLE)
    assert meta["analyzer_errors"] == [{"analyzer": "contextguard-iac", "error": "RuntimeError: analyzer bug"}]
    assert any(f.rule_id == "PY-SQLI" for f in fs) and not any(f.file.endswith(".tf") for f in fs)


def test_gate_is_incomplete_even_without_blocking_findings(monkeypatch):
    meta = {"analyzer_errors": [{"analyzer": "contextguard-ast", "error": "RuntimeError: analyzer bug"}]}
    g = policy.evaluate([], meta=meta)
    assert g["status"] == "incomplete" and not g["passed"] and g["summary"].startswith("INCOMPLETE")
    assert policy.evaluate([], meta={"analyzer_errors": []})["passed"]


def test_optional_analyzer_failure_is_reported_but_does_not_block():
    meta = {"analyzer_errors": [{"analyzer": "bandit", "error": "CalledProcessError"}]}
    assert policy.evaluate([], meta=meta)["passed"]


def test_policy_can_opt_out():
    pol = policy.load_policy()
    pol["incomplete"]["fail_on_analyzer_error"] = False
    meta = {"analyzer_errors": [{"analyzer": "contextguard-ast", "error": "x"}]}
    assert policy.evaluate([], pol, meta)["passed"]


def test_diff_scan_with_a_crashing_analyzer_cannot_pass(svc, monkeypatch):
    """Without the INCOMPLETE state a head-side crash would make findings look 'resolved' and the gate pass."""
    monkeypatch.setattr(generic, "analyze", _boom)
    scan = svc.scan_diff("acme-orders", patch_name="pr-102-invoices")
    g = scan["gate"]
    assert g["status"] == "incomplete" and not g["passed"]
    assert any("contextguard-patterns" in r for r in g["incomplete"])
    assert any("(base)" in r for r in g["incomplete"])  # both sides of the diff are checked
    from contextguard.reporting import pr_comment
    assert "Analyzer failed" in pr_comment(scan)


def test_cli_exits_2_when_incomplete(monkeypatch, data_dir, capsys):
    from contextguard import cli
    monkeypatch.setenv("CG_DATA_DIR", data_dir)
    monkeypatch.setattr(generic, "analyze", _boom)
    import contextguard.service as service
    monkeypatch.setattr(service, "DATA_DIR", data_dir)
    assert cli.main(["diff", "acme-orders", "--patch", "pr-102-invoices"]) == 2
    assert "analyzer failed: contextguard-patterns" in capsys.readouterr().out


@pytest.mark.skipif(not bandit_adapter.available(), reason="bandit not installed")
def test_bandit_crash_does_not_block(monkeypatch):
    monkeypatch.setattr(bandit_adapter, "run", _boom)
    fs, meta = engine.scan_files(SAMPLE)
    assert meta["analyzer_errors"][0]["analyzer"] == "bandit"
    assert policy.evaluate([], meta=meta)["passed"]
