// Contract test: drives the real engine exactly as the extension does (same arguments, environment and JSON),
// without VS Code: scan uncommitted changes -> problems -> verified quick fix -> apply -> re-scan.
const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const core = require("../out/core.js");

const ENGINE = path.resolve(__dirname, "..", "..", "..", "..");           // repository root (contains code/src)
const PYTHON = process.env.CG_PYTHON || "python3";
const FIXTURE = path.join(ENGINE, "code", "src", "sample_data");
const haveTools = spawnSync(PYTHON, ["--version"]).status === 0 && spawnSync("git", ["--version"]).status === 0;

function engine(args, repo) {
  const env = core.engineEnv(ENGINE, repo, process.env, path.delimiter, path.join);
  return spawnSync(PYTHON, args, { cwd: path.join(ENGINE, "code", "src"), env, encoding: "utf8", maxBuffer: 50 * 1024 * 1024 });
}

test("scan of uncommitted changes, verified quick fix, re-scan", { skip: !haveTools && "python3 or git missing" }, () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "cg-ext-"));
  fs.cpSync(path.join(FIXTURE, "repos", "acme-orders"), repo, { recursive: true });
  const git = (...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: repo, encoding: "utf8" });
  git("init", "-q", "-b", "main");
  git("add", "-A");
  git("commit", "-qm", "base");
  git("apply", path.join(FIXTURE, "patches", "pr-101-customer-lookup-and-discounts.patch")); // left uncommitted
  const result = path.join(repo, core.RESULT_FILE);
  fs.mkdirSync(path.dirname(result), { recursive: true });
  const mergeBase = git("merge-base", "HEAD", "HEAD").trim();

  let r = engine(core.scanArgs(repo, mergeBase, result), repo);
  assert.equal(r.status, 0, r.stderr);
  const scan = JSON.parse(fs.readFileSync(result, "utf8"));
  const sqli = core.problemsFromScan(scan).find((p) => p.file === "db.py" && p.code.startsWith("PY-SQLI") && p.blocking);
  assert.ok(sqli, "the new SQL injection in the uncommitted change is reported");
  assert.equal(sqli.level, "error");
  assert.equal(core.statusText(scan).state, "failed");

  r = engine(core.fixArgs(scan.id, sqli.fingerprint), repo);
  assert.equal(r.status, 0, r.stderr);
  const fix = JSON.parse(r.stdout);
  assert.equal(core.describeFix(fix).canApply, true, JSON.stringify(fix.reasons));
  const current = fs.readFileSync(path.join(repo, "db.py"), "utf8");
  const edit = core.prepareEdit(current, fix.files["db.py"].before, fix.files["db.py"].after);
  assert.equal(edit.ok, true);
  assert.equal(core.prepareEdit(current + "# edited after the scan\n", fix.files["db.py"].before, fix.files["db.py"].after).ok, false);
  fs.writeFileSync(path.join(repo, "db.py"), edit.text);

  r = engine(core.scanArgs(repo, mergeBase, result), repo);
  assert.equal(r.status, 0, r.stderr);
  const after = JSON.parse(fs.readFileSync(result, "utf8"));
  assert.ok(!core.problemsFromScan(after).some((p) => p.fingerprint === sqli.fingerprint), "fixed finding is gone");
  assert.equal(git("status", "--porcelain").includes(".contextguard"), true); // untracked here: no hook installed

  r = engine(core.installHookArgs(repo, "origin/main"), repo);
  assert.equal(r.status, 0, r.stderr);
  assert.match(fs.readFileSync(path.join(repo, ".git", "hooks", "pre-push"), "utf8"), /contextguard-hook v1/);
  assert.equal(git("status", "--porcelain").includes(".contextguard"), false); // now excluded via .git/info/exclude
  fs.rmSync(repo, { recursive: true, force: true });
});
