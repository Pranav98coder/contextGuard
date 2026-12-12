// Smoke test of the VS Code glue with a minimal mock of the `vscode` API: activation registers the commands and
// the quick-fix provider, loads an existing .contextguard/last-scan.json into diagnostics and the status bar.
const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("module");
const fs = require("fs");
const os = require("os");
const path = require("path");

function mockVscode(root) {
  const commands = {}, diagnostics = new Map(), providers = [];
  const status = { text: "", tooltip: "", show() {}, dispose() {} };
  class Range { constructor(a, b, c, d) { Object.assign(this, { a, b, c, d }); } }
  class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
  const vscode = {
    Range, Diagnostic,
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1 }, ProgressLocation: { Notification: 15 }, ViewColumn: { Beside: -2 },
    CodeActionKind: { QuickFix: "quickfix" },
    CodeAction: class { constructor(title, kind) { Object.assign(this, { title, kind }); } },
    RelativePattern: class { constructor(base, pattern) { Object.assign(this, { base, pattern }); } },
    Uri: { file: (p) => ({ fsPath: p, toString: () => p }), parse: (s) => s },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: root } }],
      getConfiguration: () => ({ get: (_k, d) => d }),
      createFileSystemWatcher: () => ({ onDidCreate() {}, onDidChange() {}, dispose() {} }),
    },
    languages: {
      createDiagnosticCollection: () => ({ clear: () => diagnostics.clear(), set: (u, l) => diagnostics.set(u.fsPath, l), dispose() {} }),
      registerCodeActionsProvider: (_sel, p) => { providers.push(p); return { dispose() {} }; },
    },
    window: { createStatusBarItem: () => status, showWarningMessage: () => Promise.resolve(undefined) },
    commands: { registerCommand: (id, fn) => { commands[id] = fn; return { dispose() {} }; }, executeCommand() {} },
    env: { openExternal() {} },
  };
  return { vscode, commands, diagnostics, providers, status };
}

test("activation wires commands, diagnostics, status bar and quick fixes", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "cg-act-"));
  fs.mkdirSync(path.join(root, ".contextguard"));
  fs.writeFileSync(path.join(root, ".contextguard", "last-scan.json"), JSON.stringify({
    id: "diff-1", gate: { passed: false, status: "failed", summary: "FAILED - 1 blocking", blocking: [{ fingerprint: "a" }] },
    findings: [{ fingerprint: "a", file: "db.py", line: 3, rule_id: "PY-SQLI", severity: "high", status: "newly introduced", title: "SQLi" }],
  }));
  const m = mockVscode(root);
  const orig = Module._load;
  Module._load = function (req, ...rest) { return req === "vscode" ? m.vscode : orig.call(this, req, ...rest); };
  try {
    const ext = require("../out/extension.js");
    const subs = [];
    ext.activate({ subscriptions: subs });
    assert.deepEqual(Object.keys(m.commands).sort(),
      ["contextguard.fixFinding", "contextguard.installHook", "contextguard.openDashboard", "contextguard.scanChanges"]);
    const list = m.diagnostics.get(path.join(root, "db.py"));
    assert.equal(list.length, 1);
    assert.equal(list[0].severity, 0);
    assert.equal(list[0].source, "ContextGuard");
    assert.equal(m.status.text, "$(error) ContextGuard: 1 blocking");
    const actions = m.providers[0].provideCodeActions(null, null, { diagnostics: list });
    assert.equal(actions.length, 1);
    assert.deepEqual(actions[0].command.arguments, ["a"]);
    assert.equal(m.providers[0].provideCodeActions(null, null, { diagnostics: [{ source: "other" }] }).length, 0);
  } finally {
    Module._load = orig;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
