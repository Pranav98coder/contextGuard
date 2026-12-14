# ContextGuard architecture diagram (as built). Run: python docs/architecture/generate.py docs/architecture/architecture.svg
from html import escape as e
import sys
W, H = 1500, 1150
out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Inter,Segoe UI,Helvetica,Arial,sans-serif">',
       '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="#475569"/></marker></defs>',
       f'<rect width="{W}" height="{H}" fill="#f8fafc"/>',
       '<text x="40" y="46" font-size="26" font-weight="700" fill="#0f172a">ContextGuard - architecture</text>',
       '<text x="40" y="72" font-size="14" fill="#475569">Same engine everywhere: in the editor, in the git pre-push hook, in CI on every pull request, and behind the dashboard</text>']
C = {"in": ("#eef2ff", "#6366f1"), "api": ("#f1f5f9", "#334155"), "core": ("#ecfeff", "#0891b2"), "gov": ("#fef3c7", "#d97706"),
     "fix": ("#ecfdf5", "#059669"), "out": ("#fdf2f8", "#db2777"), "opt": ("#f8fafc", "#94a3b8"), "gh": ("#f5f3ff", "#7c3aed")}
def box(x, y, w, h, title, lines, kind, new=False, dash=False, fs=12.5):
    f, s = C[kind]; d = ' stroke-dasharray="7 4"' if (new or dash) else ''
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{f}" stroke="{s}" stroke-width="{2.2 if new else 1.8}"{d}/>')
    out.append(f'<text x="{x+12}" y="{y+24}" font-size="15" font-weight="700" fill="#0f172a">{e(title)}</text>')
    if new:
        out.append(f'<rect x="{x+w-52}" y="{y+9}" width="42" height="19" rx="9" fill="#dc2626"/><text x="{x+w-31}" y="{y+23}" font-size="11" font-weight="700" fill="#fff" text-anchor="middle">NEW</text>')
    for i, l in enumerate(lines):
        bold = l.startswith("+ ")
        out.append(f'<text x="{x+12}" y="{y+46+i*17.5}" font-size="{fs}" fill="{"#b91c1c" if bold else "#334155"}"{" font-weight=\"600\"" if bold else ""}>{e(l)}</text>')
def arrow(x1, y1, x2, y2, label=None, lx=None, ly=None):
    out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#475569" stroke-width="1.8" marker-end="url(#a)"/>')
    if label: out.append(f'<text x="{lx if lx is not None else (x1+x2)/2+6}" y="{ly if ly is not None else (y1+y2)/2-6}" font-size="11.5" fill="#475569">{e(label)}</text>')
def path(d, label=None, lx=0, ly=0, dash=False):
    out.append(f'<path d="{d}" fill="none" stroke="#475569" stroke-width="1.8"{" stroke-dasharray=\"5 4\"" if dash else ""} marker-end="url(#a)"/>')
    if label: out.append(f'<text x="{lx}" y="{ly}" font-size="11.5" fill="#475569">{e(label)}</text>')
def band(y, label):
    out.append(f'<text x="40" y="{y}" font-size="11" font-weight="700" letter-spacing="1.5" fill="#64748b">{e(label)}</text>')

# ---- 1. developer machine
band(104, "1 · DEVELOPER MACHINE")
box(40, 114, 430, 150, "VS Code extension", ["squiggles + Problems panel on the exact lines", "status bar: passed / N blocking / incomplete",
    "Scan my changes (incl. uncommitted) · Install hook", "Quick fix → contextguard fix: verified patch,",
    "applied only if the file is unchanged · watches last-scan"], "in")
box(490, 114, 290, 150, "git pre-commit hook", ["scans the staged diff", "fast feedback before a commit", "exit 2 = commit blocked", "optional: install-hooks --pre-commit"], "in")
box(800, 114, 330, 150, "git pre-push hook", ["scans exactly the commits being pushed", "(remote tip, or merge-base for a new branch)", "gate FAILED / INCOMPLETE = push blocked",
    "tool error = push allowed, CI still checks", "--no-verify skips it → CI still checks"], "in")
box(1150, 114, 310, 150, "ContextGuard CLI (local)", ["contextguard diff <repo> --base A --head B", "install-hooks · fix · audit verify", "writes last-scan.json · SARIF · JSON",
    "runs the engine (3-4) below", "exit 0 pass · 2 failed / incomplete"], "api")
arrow(780, 189, 798, 189)
arrow(1130, 189, 1148, 189)
path("M 1305,114 L 1305,96 L 440,96 L 440,112", "last-scan.json → editor (file watcher)", 640, 90)
# ---- 2. github
band(318, "2 · GITHUB")
box(40, 328, 290, 112, "Push → pull request", ["feature branch → pull request", "into the protected main", "only main is deployed"], "gh")
box(350, 328, 430, 112, "CI security gate (GitHub Actions)", ["engine + policy from the BASE branch", "SARIF → code scanning · PR comment · fails the check",
    "optional: approved decisions ⇄ dashboard (API token)", "also ci: tests · e2e · extension · Docker"], "gh")
box(800, 328, 330, 112, "Branch protection on main", ["required checks: security-gate + ci", "approval by someone else (maker ≠ checker)", "code owners for rule files"], "gh")
box(1150, 328, 310, 112, "Merge → build → deploy", ["pipeline: build · test · scan · gate", "verified fixes → re-scan → deploy", "deployment receipt in audit log"], "gh")
arrow(965, 264, 965, 290); path("M 965,290 L 185,290 L 185,326", "push allowed", 560, 304)
arrow(330, 384, 348, 384); arrow(780, 384, 798, 384); arrow(1130, 384, 1148, 384)
# ---- 3. engine
band(482, "3 · CONTEXTGUARD ENGINE")
cw, cg = 268, 20; xs = [40 + i * (cw + cg) for i in range(5)]
core = [("1 · Repo index", ["whole repo, parse-only", "routes · Depends guards · types", "call graph · config · tests", ".contextguard.yml excludes (base)"]),
        ("2 · Context engine", ["changed lines + enclosing fn", "data flow · callers · auth", "peer pattern (siblings)", "budget, reason per item"]),
        ("3 · Analyzers", ["AST taint: SQLi · path · SSRF", "authn · secrets · log leaks", "IaC · SCA (lockfiles)", "each isolated: crash recorded"]),
        ("4 · Triage", ["reachability to routes", "exploitability + guards", "false-positive validators", "disposition + priority"]),
        ("5 · Diff classifier", ["base vs head on scope", "7 statuses with reasons", "new · modified · exposed ·", "relevant · unrelated · ..."])]
for x, (t, l) in zip(xs, core): box(x, 492, cw, 118, t, l, "core")
for i in range(4): arrow(xs[i] + cw, 551, xs[i + 1], 551)
arrow(565, 440, 565, 490, "CI, hooks and server all run this same engine", 575, 470)
# ---- 4. governance
band(648, "4 · GOVERNANCE & REMEDIATION")
box(40, 658, 440, 168, "Decision memory (SQLite, append-only)", ["engineer decisions + imported precedents", "applicable · expired · conflicting · out of scope ·",
    "not approved - never auto-suppresses", "maker ≠ checker: a 2nd person approves", "audit log hash-chained (audit verify)"], "gov")
box(510, 658, 400, 168, "Policy gate (policy.yaml)", ["blocks critical/high: new · modified ·", "exposed · relevant (confidence ≥ 0.5)", "INCOMPLETE if an analyzer crashed",
    "policy version + sha256 in every verdict", "exit code → hook, CI check, pipeline"], "gov")
box(940, 658, 520, 168, "Remediation & verification", ["AST fixers → unified diff (SQL binds, path resolve,", "SSRF allow-list, header allow-list, auth Depends …)",
    "verified = re-scan clean + repo tests pass", "and exploit probe: works before the fix, blocked after", "offered in VS Code as a verified Quick fix"], "fix")
arrow(xs[4] + cw / 2, 610, xs[4] + cw / 2, 634); path(f"M {xs[4]+cw/2},634 L 455,634 L 455,656")
arrow(480, 742, 508, 742); arrow(910, 742, 938, 742, "fail →", 914, 732)
# ---- 5. server + outputs
band(868, "5 · SERVER & OUTPUTS")
box(40, 878, 560, 112, "FastAPI server + React dashboard (Docker :8080)", ["REST /api/v1 · live pipeline (SSE) · API tokens for CI", "login + roles: decisions, approvals, audit",
    "repos from Git (clone · fetch · compare branches) · CI results"], "api")
box(620, 878, 300, 112, "Optional local LLM (Ollama)", ["explanations only", "never decides findings or the gate", "off by default"], "opt", dash=True)
box(940, 878, 520, 112, "Outputs", ["editor diagnostics · terminal summary (hooks)", "SARIF → GitHub Security tab · PR comment",
    "JSON report · traceability (OWASP) · deployment receipt"], "out")
path("M 40,190 L 22,190 L 22,934 L 38,934", "Open dashboard", 30, 852, dash=True)
arrow(1200, 826, 1200, 876)
# ---- storage + legend
box(40, 1018, 1420, 66, "Storage (CG_DATA_DIR on the server; .contextguard/ in each clone, git-excluded)",
    ["SQLite: scans · decisions (append-only) · audit log (hash-chained) · accounts + API tokens (hashes) | Git clones · fix workspaces · deployments | no production data"], "api")
lx = 40; ly = 1112
out.append(f'<text x="{lx}" y="{ly}" font-size="12" fill="#334155">All components are implemented; branch protection is a GitHub setting (docs/BRANCH_PROTECTION.md). Dashed: optional.</text>')
for i, (k, t) in enumerate([("in", "developer"), ("gh", "GitHub"), ("core", "analysis"), ("gov", "governance"), ("fix", "remediation"), ("out", "outputs")]):
    f, s = C[k]; out.append(f'<rect x="{lx+840+i*100}" y="{ly-11}" width="12" height="12" fill="{f}" stroke="{s}"/><text x="{lx+856+i*100}" y="{ly}" font-size="11" fill="#475569">{t}</text>')
out.append('</svg>')
open(sys.argv[1], "w").write("\n".join(out))
