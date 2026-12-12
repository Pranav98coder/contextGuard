"""Scenarios A, B and C on atlas-order-services, loaded read-only from repo-archives/atlas-order-services-main.zip.

Runs fully offline. Skipped when that archive has not been placed in repo-archives/ (it is not distributed here).
"""
import json
import os
import shutil
import tempfile

import pytest

from conftest import SRC

REPO = "atlas-order-services"
ARCHIVES = os.environ.get("CG_REPO_ARCHIVES_DIR") or os.path.join(os.path.dirname(os.path.dirname(SRC)), "repo-archives")
GT = json.load(open(os.path.join(SRC, "contextguard", "data", "ground_truth", f"{REPO}.json")))

pytestmark = pytest.mark.skipif(not os.path.exists(os.path.join(ARCHIVES, "atlas-order-services-main.zip")),
                                reason="atlas-order-services archive not in repo-archives/")


@pytest.fixture(scope="module")
def atlas():
    from contextguard.service import Service
    d = tempfile.mkdtemp(prefix="cg_atlas_")
    s = Service(data_dir=d, archives_dir=ARCHIVES)
    yield s
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def full(atlas):
    return atlas.scan_full(REPO, actor="test")


def _match(e, f):
    from contextguard.groundtruth import match as m
    return m(e, f)


def test_official_zip_is_loaded_read_only_and_listed_first(atlas):
    repos = atlas.repos()
    assert repos[0]["name"] == REPO and repos[0]["read_only"] and repos[0]["default"]
    names = {(p["repo"], p["name"]) for p in atlas.patches()}
    assert {(REPO, "candidate-a"), (REPO, "candidate-b")} <= names


def test_fastapi_routes_prefix_and_depends_auth_are_indexed(atlas):
    from contextguard.pyindex import RepoIndex
    ix = RepoIndex(atlas.repo_path(REPO))
    routes = {f.route["path"]: f for f in ix.routes()}
    assert "/api/v1/products/search" in routes and "/health" in routes
    assert routes["/api/v1/products/search"].auth == ["Depends(current_principal)"]
    assert routes["/api/v1/audit-events"].is_admin_protected
    assert routes["/api/v1/auth/token"].auth == []
    # int-typed path parameters are validated by FastAPI; the injected principal is not user input
    assert routes["/api/v1/orders/{order_id}"].param_types["order_id"] == "int"
    assert "_" in routes["/api/v1/orders/{order_id}"].param_deps


def test_scenario_a_detects_expected_findings_without_false_positives(full):
    fs = full["findings"]
    for e in GT["full_scan"]["actionable"]:
        f = next((f for f in fs if _match(e, f)), None)
        assert f is not None, f"missed {e['id']} {e['rule_id']} {e['file']}"
        assert f["status"] != "likely non-actionable" and f["disposition"] == "true_positive", e["id"]
    for e in GT["full_scan"]["non_actionable"]:
        f = next(f for f in fs if _match(e, f))
        assert f["status"] == "likely non-actionable", e["id"]
    for e in GT["full_scan"]["needs_context"]:
        assert next(f for f in fs if _match(e, f))["disposition"] == "needs_context"
    for e in GT["full_scan"]["must_not_report"]:
        assert not any(_match(e, f) and f["status"] != "likely non-actionable" for f in fs), e["why"]
    expected = len(GT["full_scan"]["actionable"]) + len(GT["full_scan"]["non_actionable"]) + len(GT["full_scan"]["needs_context"])
    assert len(fs) == expected


def test_scenario_a_reachability_and_mitigating_context(full):
    by = {(f["rule_id"], f["symbol"].split(".")[-1]): f for f in full["findings"]}
    sqli = by[("PY-SQLI", "catalog_search")]
    assert sqli["reachability"]["level"] == "user-input" and "GET /api/v1/products/search" in sqli["reachability"]["summary"]
    path = by[("PY-PATH", "read_by_name")]
    assert path["validation"]["mitigations"] and path["exploitability"] < sqli["exploitability"]
    fp = by[("PY-SQLI", "filtered_products")]
    assert fp["validation"]["sanitizers"] == ["allow-list"] and fp["disposition"] == "false_positive"


def test_dependency_inventory_ignores_documentation_only_package(full):
    inv = full["meta"]["dependency_inventory"]
    assert inv["lockfiles"] == ["uv.lock"] and inv["resolved_packages"] > 50
    assert [n["package"] for n in inv["not_installed_references"]] == ["northstar-connector"]
    assert any("HIST-007" in p for p in inv["not_installed_references"][0]["precedents"])
    assert not any(f["rule_id"].startswith("SCA") for f in full["findings"])


def test_scenario_b_candidate_a_is_clean(atlas):
    s = atlas.scan_diff(REPO, patch_name="candidate-a", actor="test")
    assert s["gate"]["passed"]
    assert not [f for f in s["findings"] if f["status"] in ("newly introduced", "modified", "exposed by the change")]
    assert s["context"]["stats"]["percent_of_repo"] < 10


def test_scenario_b_candidate_b_new_sqli_and_missing_auth(atlas):
    s = atlas.scan_diff(REPO, patch_name="candidate-b", actor="test")
    new = sorted((f["rule_id"], f["line"]) for f in s["findings"] if f["status"] == "newly introduced")
    assert new == [("PY-AUTHN", 80), ("PY-SQLI", 35), ("PY-SQLI", 45)]
    assert not s["gate"]["passed"]
    sqli = next(f for f in s["findings"] if f["rule_id"] == "PY-SQLI")
    assert "unauthenticated route GET /api/v1/customers/{customer_id}/summary" in sqli["reachability"]["summary"]
    authn = next(f for f in s["findings"] if f["rule_id"] == "PY-AUTHN")
    assert authn["severity"] == "high" and any("bypasses the established guard" in e for e in authn["evidence"])
    kinds = {i["kind"]: i for i in s["context"]["items"]}
    assert "auth_control" in kinds and "peer_pattern" in kinds
    assert "customer_id: int there vs str here" in kinds["peer_pattern"]["reason"]


def test_scenario_c_historical_precedents_are_surfaced_never_applied(atlas, full):
    ids = {d["external_id"]: d for d in atlas.memory.all() if d.get("external_id")}
    assert set(ids) == {f"HIST-00{i}" for i in range(1, 9)}
    assert ids["HIST-005"]["approval_status"] == "pending" and ids["HIST-003"]["approval_status"] == "approved"
    assert atlas.seed_memory() == 0  # idempotent
    for e in GT["memory_full_scan"]:
        f = next(f for f in full["findings"] if _match(e, f))
        m = next(m for m in f["memory"] if m["decision"]["external_id"] == e["decision"])
        assert m["applicability"] == e["applicability"], e
        assert f["status"] != "resolved" and f["review"]["state"] == "needs_human_review"


def test_scenario_c_engineer_adopts_precedent_with_lineage(atlas):
    scan = atlas.scan_full(REPO, actor="test")
    f = next(f for f in scan["findings"] if f["symbol"].endswith("filtered_products"))
    prior = atlas.memory.by_external_id("HIST-003")
    res = atlas.record_decision(scan["id"], f["fingerprint"], "false_positive", "test engineer",
                                comment="allow-listed ORDER BY, bound filter", scope={"repos": [REPO], "paths": [f["file"]]},
                                prior_id=prior["id"])
    assert res["decision"]["related_prior_id"] == prior["id"]
    assert [d["id"] for d in res["lineage"]][:1] == [prior["id"]]
    again = atlas.scan_full(REPO, actor="test")
    g = next(x for x in again["findings"] if x["symbol"].endswith("filtered_products"))
    assert g["memory"][0]["applicability"] == "applicable" and g["review"]["state"] == "awaiting_approval"
    atlas.approve_decision(res["decision"]["id"], "security lead")  # maker != checker
    g = next(x for x in atlas.scan_full(REPO, actor="test")["findings"] if x["symbol"].endswith("filtered_products"))
    assert g["review"]["state"] == "reviewed" and g["review"]["approved_by"] == "security lead"
    assert atlas.memory.get(prior["id"])["external_id"] == "HIST-003"  # original kept (append-only)


def test_candidate_b_fixes_are_verified_with_repo_tests_and_probe(atlas):
    s = atlas.scan_diff(REPO, patch_name="candidate-b", actor="test")
    sqli = next(f for f in s["findings"] if f["rule_id"] == "PY-SQLI")
    out = atlas.verify(s["id"], sqli["fingerprint"])
    v = out["verification"]
    assert v["verdict"] == "verified", v
    assert v["probe"]["exploit_reproduced_before"] and v["probe"]["blocked_after"]
    assert v["tests"]["after"]["ran"] and v["tests"]["after"]["failed"] == 0
    assert ".bindparams(customer_id=customer_id)" in out["proposal"]["patch"]
    authn = next(f for f in s["findings"] if f["rule_id"] == "PY-AUTHN")
    p = atlas.propose(s["id"], authn["fingerprint"])
    assert p["fixable"] and "_: PrincipalDependency" in p["patch"]


def test_health_route_and_versioned_api_alias(atlas):
    from fastapi.testclient import TestClient

    from contextguard import api
    api.set_service(atlas)
    c = TestClient(api.app)
    assert c.get("/health").json()["status"] == "ok"
    assert c.get("/api/v1/repos").json()[0]["name"] == REPO
    assert "candidate-b" in c.get("/api/v1/patches/candidate-b", params={"repo": REPO}).text or \
        "summary" in c.get("/api/v1/patches/candidate-b", params={"repo": REPO}).text
