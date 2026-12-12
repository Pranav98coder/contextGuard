// ContextGuard for VS Code: shows the last scan (written by the git pre-push hook or by "Scan my changes") as
// squiggles, Problems-panel entries and a status-bar verdict, and offers verified quick fixes.
// VS Code has no "before push" event, so the hook does the blocking and this extension does the showing.
import * as vscode from "vscode";
import { execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";
import {
  RESULT_FILE, Scan, FixResult, describeFix, engineEnv, fixArgs, installHookArgs, prepareEdit, problemsFromScan, scanArgs, statusText,
} from "./core";

let diagnostics: vscode.DiagnosticCollection;
let statusItem: vscode.StatusBarItem;
let lastScan: Scan | undefined;
const fingerprints = new WeakMap<vscode.Diagnostic, string>();

const cfg = () => vscode.workspace.getConfiguration("contextguard");
const root = () => vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;

export function activate(ctx: vscode.ExtensionContext) {
  diagnostics = vscode.languages.createDiagnosticCollection("contextguard");
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusItem.command = "contextguard.scanChanges";
  render(undefined);
  statusItem.show();
  ctx.subscriptions.push(
    diagnostics, statusItem,
    vscode.commands.registerCommand("contextguard.scanChanges", scanChanges),
    vscode.commands.registerCommand("contextguard.installHook", installHook),
    vscode.commands.registerCommand("contextguard.fixFinding", fixFinding),
    vscode.commands.registerCommand("contextguard.openDashboard",
      () => vscode.env.openExternal(vscode.Uri.parse(cfg().get<string>("serverUrl", "http://localhost:8080")))),
    vscode.languages.registerCodeActionsProvider({ scheme: "file" }, new FixProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
  );
  const dir = root();
  if (!dir) return;
  // the hook runs outside VS Code (e.g. `git push` in a terminal); watching its result file is how it shows up here
  const watcher = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(dir, RESULT_FILE));
  watcher.onDidCreate(() => load(dir, true));
  watcher.onDidChange(() => load(dir, true));
  ctx.subscriptions.push(watcher);
  load(dir, false);
}

function run(cmd: string, args: string[], opts: { cwd: string; env?: NodeJS.ProcessEnv }): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { ...opts, maxBuffer: 50 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = err ? (typeof (err as any).code === "number" ? (err as any).code : -1) : 0;
      resolve({ code, stdout: String(stdout), stderr: String(stderr || (err && code === -1 ? err.message : "")) });
    });
  });
}

/** Run the engine from its own source folder, so nothing in the scanned repository can shadow a Python module. */
function engine(args: string[], repo: string) {
  const enginePath = cfg().get<string>("enginePath", "");
  if (!enginePath) throw new Error("Set 'contextguard.enginePath' to the folder of the ContextGuard repository first.");
  const env = engineEnv(enginePath, repo, process.env, path.delimiter, path.join) as NodeJS.ProcessEnv;
  return run(cfg().get<string>("python", "python"), args, { cwd: path.join(enginePath, "code", "src"), env });
}

async function scanChanges() {
  const dir = root();
  if (!dir) return;
  const baseRef = cfg().get<string>("baseRef", "origin/main");
  await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: "ContextGuard: scanning your changes" }, async () => {
    try {
      const mb = await run("git", ["merge-base", baseRef, "HEAD"], { cwd: dir });
      if (mb.code !== 0) throw new Error(`no common history with ${baseRef}: ${mb.stderr.trim()}`);
      fs.mkdirSync(path.join(dir, ".contextguard"), { recursive: true });
      const r = await engine(scanArgs(dir, mb.stdout.trim(), path.join(dir, RESULT_FILE)), dir);
      if (r.code !== 0) throw new Error(r.stderr.trim() || `exit ${r.code}`);
      load(dir, true);
    } catch (e) {
      vscode.window.showErrorMessage(`ContextGuard: ${(e as Error).message}`);
    }
  });
}

function load(dir: string, notify: boolean) {
  const file = path.join(dir, RESULT_FILE);
  if (!fs.existsSync(file)) return;
  let scan: Scan;
  try { scan = JSON.parse(fs.readFileSync(file, "utf8")); } catch { return; }
  lastScan = scan;
  diagnostics.clear();
  const byFile = new Map<string, vscode.Diagnostic[]>();
  const sev = { error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning, hint: vscode.DiagnosticSeverity.Hint };
  for (const p of problemsFromScan(scan)) {
    const d = new vscode.Diagnostic(new vscode.Range(p.startLine, 0, p.endLine, Number.MAX_SAFE_INTEGER), p.message, sev[p.level]);
    d.source = "ContextGuard";
    d.code = p.code;
    fingerprints.set(d, p.fingerprint);
    byFile.set(p.file, [...(byFile.get(p.file) ?? []), d]);
  }
  for (const [rel, list] of byFile) diagnostics.set(vscode.Uri.file(path.join(dir, rel)), list);
  render(scan);
  if (notify && scan.gate && !scan.gate.passed) {
    vscode.window.showWarningMessage(`ContextGuard: ${scan.gate.summary}`, "Show problems", "Open dashboard").then((pick) => {
      if (pick === "Show problems") vscode.commands.executeCommand("workbench.actions.view.problems");
      if (pick === "Open dashboard") vscode.commands.executeCommand("contextguard.openDashboard");
    });
  }
}

function render(scan: Scan | undefined) {
  const s = statusText(scan);
  statusItem.text = s.text;
  statusItem.tooltip = s.tooltip;
}

class FixProvider implements vscode.CodeActionProvider {
  provideCodeActions(_doc: vscode.TextDocument, _range: vscode.Range, context: vscode.CodeActionContext): vscode.CodeAction[] {
    return context.diagnostics.filter((d) => d.source === "ContextGuard" && fingerprints.has(d)).map((d) => {
      const a = new vscode.CodeAction(`ContextGuard: propose a verified fix for ${d.code}`, vscode.CodeActionKind.QuickFix);
      a.command = { command: "contextguard.fixFinding", title: "Propose verified fix", arguments: [fingerprints.get(d)] };
      a.diagnostics = [d];
      return a;
    });
  }
}

async function fixFinding(fingerprint: string) {
  const dir = root();
  if (!dir || !lastScan) return;
  let result: FixResult;
  try {
    const r = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification,
      title: "ContextGuard: proposing a fix and verifying it (re-scan, your tests, exploit probe)" }, () => engine(fixArgs(lastScan!.id, fingerprint), dir));
    if (r.code !== 0) throw new Error(r.stderr.trim() || `exit ${r.code}`);
    result = JSON.parse(r.stdout);
  } catch (e) {
    vscode.window.showErrorMessage(`ContextGuard: ${(e as Error).message}`);
    return;
  }
  const info = describeFix(result);
  if (result.patch) {
    const doc = await vscode.workspace.openTextDocument({ content: result.patch, language: "diff" });
    await vscode.window.showTextDocument(doc, { preview: true, viewColumn: vscode.ViewColumn.Beside });
  }
  if (!info.canApply) { vscode.window.showWarningMessage(`ContextGuard: ${info.message}`); return; }
  const pick = await vscode.window.showInformationMessage(`ContextGuard: ${info.message}`, { modal: true }, "Apply to editor");
  if (pick !== "Apply to editor") return;
  const edit = new vscode.WorkspaceEdit();
  for (const [rel, f] of Object.entries(result.files)) {
    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(path.join(dir, rel)));
    const prepared = prepareEdit(doc.getText(), f.before, f.after);
    if (!prepared.ok) { vscode.window.showErrorMessage(`ContextGuard: not applied to ${rel}: ${prepared.reason}`); return; }
    edit.replace(doc.uri, new vscode.Range(doc.positionAt(0), doc.positionAt(doc.getText().length)), prepared.text);
  }
  await vscode.workspace.applyEdit(edit); // left unsaved: the developer reviews, saves and commits
}

async function installHook() {
  const dir = root();
  if (!dir) return;
  try {
    const r = await engine(installHookArgs(dir, cfg().get<string>("baseRef", "origin/main")), dir);
    if (r.code !== 0) throw new Error((r.stdout + r.stderr).trim());
    vscode.window.showInformationMessage(`ContextGuard: ${r.stdout.trim()}. Every git push is now scanned.`);
  } catch (e) {
    vscode.window.showErrorMessage(`ContextGuard: ${(e as Error).message}`);
  }
}

export function deactivate() {}
