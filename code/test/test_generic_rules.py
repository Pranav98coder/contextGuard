"""Multi-language pattern rules and IaC checks."""
from conftest import write_repo

from contextguard.analyzers import generic, iac


def test_java_go_js_rules(tmp_path):
    root = write_repo(tmp_path, {
        "A.java": 'class A { void f(String id) throws Exception { stmt.executeQuery("SELECT * FROM u WHERE id=" + id); '
                  'Runtime.getRuntime().exec("ping " + id); } }\n',
        "m.go": 'func f(id string) { db.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id)) }\n'
                'var c = &tls.Config{InsecureSkipVerify: true}\n',
        "x.js": 'el.innerHTML = userInput;\nel.innerHTML = "<b>static</b>";\nexec(`ls ${dir}`);\n'})
    rules = {(f.rule_id, f.file) for f in generic.analyze(root, ["A.java", "m.go", "x.js"])}
    assert {("JAVA-SQLI", "A.java"), ("JAVA-CMDI", "A.java"), ("GO-SQLI", "m.go"), ("GO-TLS", "m.go"),
            ("JS-XSS", "x.js"), ("JS-CMDI", "x.js")} <= rules
    assert sum(1 for f in generic.analyze(root, ["x.js"]) if f.rule_id == "JS-XSS") == 1


def test_k8s_and_compose(tmp_path):
    root = write_repo(tmp_path, {"k8s/dep.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  privileged: true\n",
                                 "app.properties": "db.password=Hunter2Hunter2\napi.key=${API_KEY}\n"})
    rules = [f.rule_id for f in iac.analyze(root, ["k8s/dep.yaml", "app.properties"])]
    assert rules.count("K8S-PRIVILEGED") == 1 and rules.count("CONFIG-SECRET") == 1
