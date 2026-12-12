// Unit tests for the editor-independent logic (run: npm test). Uses a real scan written by the pre-push hook shape.
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("path");
const core = require("../out/core.js");

const scan = {
  id: "diff-1",
  gate: { passed: false, status: "failed", summary: "FAILED - 2 blocking finding(s)", blocking: [{ fingerprint: "a" }, { fingerprint: "b" }] },
  findings: [
    { fingerprint: "a", file: "db.py", line: 49, end_line: 51, rule_id: "PY-SQLI", cwe: "CWE-89", severity: "high", status: "newly introduced",
      title: "SQL query built from untrusted input", status_reason: "introduced by this change", remediation: "bind parameters" },
    { fingerprint: "b", file: "reports.py", line: 8, rule_id: "PY-CMDI", severity: "critical", status: "modified", title: "OS command" },
    { fingerprint: "c", file: "app.py", line: 57, rule_id: "PY-DEBUG", severity: "medium", status: "modified", title: "Debug mode" },
    { fingerprint: "d", file: "auth.py", line: 8, rule_id: "PY-WEAKHASH", severity: "high", status: "pre-existing and unrelated", title: "Weak hash" },
    { fingerprint: "e", file: "files.py", line: 7, rule_id: "PY-PATH", severity: "high", status: "resolved", title: "Path" },
    { fingerprint: "f", file: "tests/t.py", line: 0, rule_id: "PY-SECRET", severity: "high", status: "likely non-actionable", title: "Secret" },
  ],
};

test("change-related findings are errors/warnings, unrelated ones hints, resolved ones dropped", () => {
  const p = core.problemsFromScan(scan);
  const by = Object.fromEntries(p.map((x) => [x.fingerprint, x]));
  assert.equal(by.a.level, "error");
  assert.equal(by.b.level, "error");
  assert.equal(by.c.level, "warning");
  assert.equal(by.d.level, "hint");
  assert.equal(by.f.level, "hint");
  assert.equal(by.e, undefined);
  assert.deepEqual([by.a.startLine, by.a.endLine], [48, 50]);
  assert.equal(by.f.startLine, 0); // line 0 never becomes -1
  assert.equal(by.a.code, "PY-SQLI (CWE-89)");
  assert.ok(by.a.blocking && by.a.message.startsWith("[blocks the gate]") && by.a.message.includes("Fix: bind parameters"));
  assert.ok(!by.c.blocking);
});

test("status bar reflects passed, failed, incomplete and no scan", () => {
  assert.equal(core.statusText(undefined).state, "none");
  assert.equal(core.statusText(scan).text, "$(error) ContextGuard: 2 blocking");
  assert.equal(core.statusText({ id: "x", gate: { passed: true, summary: "PASSED" } }).state, "passed");
  assert.equal(core.statusText({ id: "x", gate: { passed: false, status: "incomplete", summary: "INCOMPLETE" } }).state, "incomplete");
});

test("engine runs with its own source on PYTHONPATH and per-repository state", () => {
  const env = core.engineEnv("/opt/cg", "/work/app", { PYTHONPATH: "/x", HOME: "/h" }, ":", path.posix.join);
  assert.equal(env.PYTHONPATH, "/opt/cg/code/src:/x");
  assert.equal(env.CG_DATA_DIR, "/work/app/.contextguard/data");
  assert.equal(env.CG_REPO_ARCHIVES_DIR, "off");
  assert.equal(env.HOME, "/h");
  assert.equal(core.engineEnv("/opt/cg", "/w", {}, ":", path.posix.join).PYTHONPATH, "/opt/cg/code/src");
});

test("CLI arguments", () => {
  assert.deepEqual(core.scanArgs("/w", "abc123", "/w/.contextguard/last-scan.json"),
    ["-m", "contextguard", "diff", "/w", "--base", "abc123", "--json", "/w/.contextguard/last-scan.json", "--no-gate"]);
  assert.deepEqual(core.fixArgs("diff-1", "a"), ["-m", "contextguard", "fix", "diff-1", "a"]);
  assert.deepEqual(core.installHookArgs("/w", "origin/main"), ["-m", "contextguard", "install-hooks", "/w", "--base", "origin/main"]);
});

test("a fix is applied only onto the text it was verified against, keeping the file's line endings", () => {
  const before = "a\nb\n", after = "a\nB\n";
  assert.deepEqual(core.prepareEdit("a\nb\n", before, after), { ok: true, text: "a\nB\n" });
  assert.deepEqual(core.prepareEdit("a\r\nb\r\n", before, after), { ok: true, text: "a\r\nB\r\n" });
  const changed = core.prepareEdit("a\nb\nnew line\n", before, after);
  assert.equal(changed.ok, false);
  assert.match(changed.reason, /changed since the scan/);
});

test("unverified or unfixable proposals can never be applied", () => {
  assert.equal(core.describeFix({ fixable: false, verified: false, files: {}, guidance: "rotate the secret" }).canApply, false);
  const nv = core.describeFix({ fixable: true, verified: false, verdict: "failed", reasons: ["tests failed"], files: {} });
  assert.equal(nv.canApply, false);
  assert.match(nv.message, /NOT verified.*tests failed/);
  assert.equal(core.describeFix({ fixable: true, verified: true, files: {}, explanation: "bound", reasons: ["re-scan clean"] }).canApply, true);
});
