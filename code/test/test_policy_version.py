"""Every gate verdict records which policy produced it (name, version, SHA-256 of the effective content)."""
import shutil

import pytest

from contextguard import policy
from contextguard.reporting import pr_comment, sarif
from contextguard.settings import POLICY_FILE


def test_verdict_names_policy_version_and_hash():
    g = policy.evaluate([])
    assert g["policy"] == "default-promotion-policy" and g["policy_version"] == 1
    assert len(g["policy_sha256"]) == 64 and int(g["policy_sha256"], 16) >= 0


def test_hash_ignores_comments_but_tracks_rule_changes(tmp_path):
    p = tmp_path / "policy.yaml"
    shutil.copy(POLICY_FILE, p)
    base = policy.evaluate([], policy.load_policy(str(p)))["policy_sha256"]
    p.write_text("# reformatted, same rules\n\n" + p.read_text())
    assert policy.evaluate([], policy.load_policy(str(p)))["policy_sha256"] == base
    p.write_text(p.read_text().replace("min_confidence: 0.5", "min_confidence: 0.9"))
    assert policy.evaluate([], policy.load_policy(str(p)))["policy_sha256"] != base


@pytest.mark.parametrize("text,msg", [("name: x\nblock: {severities: [high], statuses: [modified]}\n", "version"),
                                      ("version: 2\nblock: {severities: []}\n", "block"),
                                      ("- just a list\n", "mapping")])
def test_malformed_policy_is_refused(tmp_path, text, msg):
    p = tmp_path / "bad.yaml"
    p.write_text(text)
    with pytest.raises(ValueError, match=msg):
        policy.load_policy(str(p))


def test_reports_and_audit_carry_the_policy(svc):
    scan = svc.scan_diff("acme-orders", patch_name="pr-102-invoices")
    g = scan["gate"]
    assert sarif(scan)["runs"][0]["properties"]["gate"]["policy_sha256"] == g["policy_sha256"]
    assert f"v{g['policy_version']}" in pr_comment(scan) and g["policy_sha256"][:12] in pr_comment(scan)
    entry = next(a for a in svc.store.audit_log() if a["action"] == "scan.diff")
    assert entry["details"]["policy"]["policy_version"] == 1
