// Editor-independent logic of the ContextGuard extension (no `vscode` import), unit-tested with node:test.

export const RESULT_FILE = ".contextguard/last-scan.json"; // written by the git hooks and by "Scan my changes"
export const CHANGE_RELATED = new Set(["newly introduced", "modified", "exposed by the change", "pre-existing but relevant"]);

export type Level = "error" | "warning" | "hint";

export interface Problem {
  file: string;
  startLine: number; // 0-based
  endLine: number; // 0-based, inclusive
  level: Level;
  message: string;
  code: string;
  fingerprint: string;
  blocking: boolean;
}

export interface Scan {
  id: string;
  findings?: any[];
  gate?: { passed?: boolean; status?: string; summary?: string; blocking?: { fingerprint: string }[]; incomplete?: string[] };
}

/** One editor problem per finding. Only what the change caused or touches is an error/warning; unrelated or
 *  non-actionable findings stay as faint hints so they do not drown the change. Resolved findings are dropped. */
export function problemsFromScan(scan: Scan): Problem[] {
  const blocking = new Set((scan.gate?.blocking ?? []).map((b) => b.fingerprint));
  const out: Problem[] = [];
  for (const f of scan.findings ?? []) {
    if (!f.file || f.status === "resolved") continue;
    const start = Math.max((f.line ?? 1) - 1, 0);
    const end = Math.max((f.end_line ?? f.line ?? 1) - 1, start);
    const related = CHANGE_RELATED.has(f.status);
    const level: Level = !related ? "hint" : ["critical", "high"].includes(f.severity) ? "error" : "warning";
    const why = f.status_reason ? ` ${f.status_reason}` : "";
    const fix = f.remediation ? `\nFix: ${f.remediation}` : "";
    out.push({
      file: f.file, startLine: start, endLine: end, level,
      message: `${blocking.has(f.fingerprint) ? "[blocks the gate] " : ""}${f.title} [${f.status}]${why}${fix}`,
      code: f.cwe ? `${f.rule_id} (${f.cwe})` : f.rule_id, fingerprint: f.fingerprint, blocking: blocking.has(f.fingerprint),
    });
  }
  return out;
}

export function statusText(scan: Scan | undefined): { text: string; tooltip: string; state: "none" | "passed" | "failed" | "incomplete" } {
  if (!scan || !scan.gate) return { text: "$(shield) ContextGuard", tooltip: "No scan yet: run 'ContextGuard: Scan my changes'", state: "none" };
  const g = scan.gate;
  if (g.passed) return { text: "$(pass) ContextGuard: gate passed", tooltip: g.summary ?? "", state: "passed" };
  if (g.status === "incomplete") return { text: "$(warning) ContextGuard: incomplete", tooltip: g.summary ?? "", state: "incomplete" };
  return { text: `$(error) ContextGuard: ${g.blocking?.length ?? 0} blocking`, tooltip: g.summary ?? "", state: "failed" };
}

/** Environment for running the engine: its source on PYTHONPATH, state kept per repository in .contextguard/. */
export function engineEnv(enginePath: string, repoRoot: string, base: Record<string, string | undefined>, sep: string,
                          join: (...p: string[]) => string): Record<string, string | undefined> {
  const src = join(enginePath, "code", "src");
  return {
    ...base,
    PYTHONPATH: [src, base.PYTHONPATH].filter(Boolean).join(sep),
    CG_DATA_DIR: join(repoRoot, ".contextguard", "data"),
    CG_REPO_ARCHIVES_DIR: "off",
    CG_MAX_WORKSPACES: "5",
    CG_LLM_PROVIDER: "none",
  };
}

/** `diff <repo> --base <merge-base>` without --head compares the working tree (committed and uncommitted
 *  changes to tracked files) with the point where the branch left the base branch. */
export function scanArgs(repoRoot: string, mergeBase: string, resultFile: string): string[] {
  return ["-m", "contextguard", "diff", repoRoot, "--base", mergeBase, "--json", resultFile, "--no-gate"];
}

export function fixArgs(scanId: string, fingerprint: string): string[] {
  return ["-m", "contextguard", "fix", scanId, fingerprint];
}

export function installHookArgs(repoRoot: string, baseRef: string): string[] {
  return ["-m", "contextguard", "install-hooks", repoRoot, "--base", baseRef];
}

const eolOf = (t: string) => (t.includes("\r\n") ? "\r\n" : "\n");
const lf = (t: string) => t.replace(/\r\n/g, "\n");

/** A verified fix is applied only onto exactly the text it was verified against (line endings aside), and keeps the
 *  file's own line endings. Anything else is refused: the developer re-scans instead of getting a blind edit. */
export function prepareEdit(current: string, before: string, after: string): { ok: true; text: string } | { ok: false; reason: string } {
  if (lf(current) !== lf(before)) {
    return { ok: false, reason: "the file changed since the scan; save your work and run 'ContextGuard: Scan my changes' again" };
  }
  const eol = eolOf(current);
  return { ok: true, text: eol === "\n" ? lf(after) : lf(after).replace(/\n/g, "\r\n") };
}

export interface FixResult {
  fixable: boolean;
  verified: boolean;
  verdict?: string;
  explanation?: string;
  guidance?: string;
  patch?: string;
  files: Record<string, { before: string; after: string }>;
  reasons?: string[];
}

/** What to tell the developer about a fix result before anything is applied. */
export function describeFix(r: FixResult): { canApply: boolean; message: string } {
  if (!r.fixable) return { canApply: false, message: `No safe automatic fix. ${r.guidance ?? ""}`.trim() };
  if (!r.verified) {
    return { canApply: false, message: `A fix was proposed but NOT verified (${r.verdict ?? "unknown"}): ${(r.reasons ?? []).join("; ")}` };
  }
  return { canApply: true, message: `Verified fix: ${r.explanation ?? ""} (${(r.reasons ?? []).join("; ")})` };
}
