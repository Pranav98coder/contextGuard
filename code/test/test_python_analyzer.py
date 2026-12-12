"""Taint analysis, validation and reachability on small synthetic snippets."""
from conftest import write_repo

from contextguard.engine import scan_files


def scan(tmp_path, files):
    fs, _ = scan_files(write_repo(tmp_path, files))
    return {(f.rule_id, f.symbol): f for f in fs}


def test_sqli_reachable_from_route_is_confirmed(tmp_path):
    fs = scan(tmp_path, {
        "app.py": "from flask import Flask, request\nimport repo\napp = Flask(__name__)\n\n"
                  "@app.route('/q')\ndef q():\n    return repo.find(request.args.get('x'))\n",
        "repo.py": "def find(x):\n    cur = None\n    cur.execute('SELECT * FROM t WHERE a = ' + x)\n"})
    f = fs[("PY-SQLI", "repo.find")]
    assert f.validation["verdict"] == "confirmed"
    assert f.reachability["level"] == "user-input"
    assert f.exploitability == 1.0  # unauthenticated route
    assert any("app.q calls find" in s.description for s in f.flow)


def test_sanitised_query_is_non_actionable(tmp_path):
    fs = scan(tmp_path, {"db.py": "def get(i):\n    cur = None\n    cur.execute(f'SELECT * FROM t WHERE id = {int(i)}')\n"})
    f = fs[("PY-SQLI", "db.get")]
    assert f.status == "likely non-actionable"
    assert f.validation["sanitizers"] == ["int"]


def test_constant_query_not_reported(tmp_path):
    fs = scan(tmp_path, {"db.py": "def get():\n    cur = None\n    cur.execute('SELECT 1')\n"})
    assert ("PY-SQLI", "db.get") not in fs


def test_shell_true_with_constant_not_reported_but_tainted_is(tmp_path):
    fs = scan(tmp_path, {"r.py": "import subprocess\n\ndef a():\n    subprocess.run('ls -l', shell=True)\n\n"
                                 "def b(x):\n    subprocess.run(f'ls {x}', shell=True)\n"})
    assert ("PY-CMDI", "r.a") not in fs
    assert fs[("PY-CMDI", "r.b")].severity == "critical"


def test_admin_route_without_role_check(tmp_path):
    fs = scan(tmp_path, {"app.py": "from flask import Flask\nfrom auth import login_required\napp = Flask(__name__)\n\n"
                                   "@app.route('/api/admin/x')\n@login_required\ndef x():\n    return 'ok'\n",
                         "auth.py": "def login_required(f):\n    return f\n"})
    assert ("PY-AUTHZ", "app.x") in fs


def test_secret_placeholder_ignored(tmp_path):
    fs = scan(tmp_path, {"c.py": "API_KEY = 'changeme'\nPASSWORD = 'R3al-Passw0rd!'\n"})
    assert [k for k in fs if k[0] == "PY-SECRET"] == [("PY-SECRET", "c.<module>")]


def test_ai_assisted_code_is_scored_identically(tmp_path):
    body = "def f(x):\n    return eval(x)\n"
    a = scan(tmp_path / "a", {"m.py": body})[("PY-EVAL", "m.f")]
    b = scan(tmp_path / "b", {"m.py": "# Generated with an AI coding assistant\n" + body})[("PY-EVAL", "m.f")]
    assert b.origin == "ai-assisted" and a.origin == "developer-written"
    assert (a.severity, a.confidence, a.exploitability, a.priority) == (b.severity, b.confidence, b.exploitability, b.priority)
