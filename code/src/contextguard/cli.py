"""ContextGuard command line: scans for CI / pre-commit hooks, policy gate, pipeline, evaluation, server."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import pipeline
from .reporting import pr_comment, sarif
from .service import Service

COLORS = {"critical": "\033[91m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[37m"}
RESET = "\033[0m"


def _print_scan(scan: dict, limit: int) -> None:
    tty = sys.stdout.isatty()
    print(f"\n{scan['label']}  [{scan['id']}]")
    print(f"  {scan['summary']['total']} findings · by status: {scan['summary']['by_status']}")
    for f in scan["findings"][:limit]:
        c = COLORS.get(f["severity"], "") if tty else ""
        print(f"  {c}{f['severity']:8}{RESET if tty else ''} {f['status']:26} {f['rule_id']:13} {f['location']:28} {f['title'][:60]}")
    g = scan["gate"]
    pv = f"  [policy {g.get('policy')} v{g.get('policy_version')}, sha256 {str(g.get('policy_sha256'))[:12]}]" if g.get("policy_version") else ""
    print(f"\n  Policy gate: {g['summary']}{pv}")
    for r in g.get("incomplete", []):
        print(f"    ⚠ analyzer failed: {r}")
    for b in g["blocking"]:
        print(f"    ⛔ {b['severity']} {b['rule_id']} {b['location']} ({b['status']})")


def _write_outputs(scan, args):
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(scan, fh, indent=2, default=str)
    if args.sarif:
        with open(args.sarif, "w") as fh:
            json.dump(sarif(scan), fh, indent=2)
    if args.comment:
        with open(args.comment, "w") as fh:
            fh.write(pr_comment(scan))


def _new_password() -> str:
    """CG_NEW_PASSWORD (for scripts) or an interactive prompt typed twice; never a command-line argument."""
    pw = os.environ.get("CG_NEW_PASSWORD")
    if pw:
        return pw
    import getpass
    pw = getpass.getpass("New password: ")
    if pw != getpass.getpass("Repeat it: "):
        raise SystemExit("passwords do not match")
    return pw


def _user_cmd(args) -> int:
    """Manage dashboard accounts directly in <CG_DATA_DIR>/auth.db (whoever can run this can read the data dir)."""
    from .auth import Accounts
    from .settings import DATA_DIR
    data_dir = os.environ.get("CG_DATA_DIR") or DATA_DIR
    os.makedirs(data_dir, exist_ok=True)
    acc = Accounts(os.path.join(data_dir, "auth.db"))
    if args.action == "list":
        for u in acc.list():
            flags = " (disabled)" if u["disabled"] else (" (locked)" if u["locked"] else "")
            print(f"{u['username']:<20} {u['role']:<10} {u['display_name']}{flags}")
        return 0
    if not args.username:
        raise SystemExit("username is required")
    try:
        if args.action == "add":
            u = acc.create(args.username, _new_password(), args.new_role, args.name)
        elif args.action == "set-role":
            if not args.role:
                raise SystemExit("usage: contextguard user set-role <username> <role>")
            u = acc.set_role(args.username, args.role)
        elif args.action in ("disable", "enable"):
            u = acc.set_disabled(args.username, args.action == "disable")
        else:
            u = acc.set_password(args.username, _new_password())
    except (ValueError, LookupError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"{u['username']}: {u['role']}" + (" (disabled)" if u["disabled"] else ""))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="contextguard", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sf = sub.add_parser("full", help="full-repository scan (repo name or local path)")
    sf.add_argument("target")
    sd = sub.add_parser("diff", help="diff-based scan with full-repository context")
    sd.add_argument("target", help="repo name or local path")
    g = sd.add_mutually_exclusive_group(required=True)
    g.add_argument("--patch", help="unified diff file or sample patch name")
    g.add_argument("--base", help="git base ref (use with --head)")
    g.add_argument("--staged", action="store_true", help="analyse staged changes (pre-commit)")
    sd.add_argument("--head", default=None)
    for sp in (sf, sd):
        sp.add_argument("--repo-name", help="name to record the scan under (default: the folder name); use the server's "
                                             "repository name so its decisions apply")
        sp.add_argument("--json")
        sp.add_argument("--sarif")
        sp.add_argument("--comment", help="write PR-comment markdown")
        sp.add_argument("--limit", type=int, default=40)
        sp.add_argument("--no-gate", action="store_true", help="always exit 0")

    pp = sub.add_parser("pipeline", help="run the end-to-end workflow")
    pp.add_argument("--repo", default=None, help="default: atlas-order-services if its archive is loaded, else acme-orders")
    pp.add_argument("--patch", default=None, help="default: candidate-b, else pr-101-customer-lookup-and-discounts")
    pp.add_argument("--no-remediate", action="store_true")
    sub.add_parser("evaluate", help="run evaluation against the ground truth and write docs/evaluation")
    sm = sub.add_parser("memory", help="decision memory: list | history <id> | export --repo NAME | import <file>")
    sm.add_argument("action", choices=["list", "history", "export", "import"])
    sm.add_argument("arg", nargs="?", help="history: decision id; import: export file")
    sm.add_argument("--repo", help="export: repository name")
    sm.add_argument("--json", help="export: write here instead of stdout")
    sr = sub.add_parser("remote", help="talk to a ContextGuard server (CI): pull-decisions | push-result <scan.json>")
    sr.add_argument("action", choices=["pull-decisions", "push-result"])
    sr.add_argument("file", nargs="?", help="push-result: the JSON written by 'contextguard diff --json'")
    sr.add_argument("--server", help="default: CG_SERVER_URL; the token is read from CG_SERVER_TOKEN")
    sr.add_argument("--repo", required=True, help="the repository's name on the server")
    sr.add_argument("--pr", type=int)
    sr.add_argument("--sha")
    sr.add_argument("--ref")
    sr.add_argument("--run-url")
    sh = sub.add_parser("install-hooks", help="install the git pre-push (and optionally pre-commit) hook into a repository")
    sh.add_argument("repo", nargs="?", default=".")
    sh.add_argument("--base", default="origin/main", help="branch a new branch is compared against (default origin/main)")
    sh.add_argument("--pre-commit", action="store_true", help="also install the pre-commit hook (scans staged changes)")
    sh.add_argument("--force", action="store_true", help="replace a hook ContextGuard did not write (it is backed up)")
    sx = sub.add_parser("fix", help="propose and verify a fix for one finding of a stored scan; prints JSON for editors")
    sx.add_argument("scan_id")
    sx.add_argument("fingerprint")
    sx.add_argument("--json", help="write the result here instead of stdout")
    sa = sub.add_parser("audit", help="audit log: verify (recompute the hash chain; exit 1 if tampered)")
    sa.add_argument("action", choices=["verify"])
    su = sub.add_parser("user", help="dashboard accounts: add | list | set-role | disable | enable | passwd")
    su.add_argument("action", choices=["add", "list", "set-role", "disable", "enable", "passwd"])
    su.add_argument("username", nargs="?")
    su.add_argument("role", nargs="?", help="for set-role: viewer | developer | approver | admin")
    su.add_argument("--role", dest="new_role", default="developer", help="for add (default developer)")
    su.add_argument("--name", default=None, help="display name, for add")
    ss = sub.add_parser("serve", help="start the API + UI")
    ss.add_argument("--host", default=(os.environ.get("CG_HOST") or "127.0.0.1"),
                    help="default 127.0.0.1 (this machine only); the Docker image listens on 0.0.0.0 inside the container")
    ss.add_argument("--port", type=int, default=int(os.environ.get("CG_PORT") or os.environ.get("APP_PORT") or "8080"))
    args = p.parse_args(argv)

    if args.cmd == "install-hooks":
        from .hooks import install
        kinds = ("pre-push", "pre-commit") if args.pre_commit else ("pre-push",)
        res = install(args.repo, kinds, base=args.base, force=args.force)
        for r in res:
            print(f"{r['hook']}: {r['action']} -> {r['path']}" + (f"\n  {r['reason']}" if r.get("reason") else ""))
        return 1 if any(r["action"] == "refused" for r in res) else 0
    if args.cmd == "user":
        return _user_cmd(args)
    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("contextguard.api:app", host=args.host, port=args.port)
        return 0
    if args.cmd == "evaluate":
        from .evaluate import main as ev
        return ev()
    svc = Service()
    if args.cmd == "remote":
        from . import remote
        try:
            if args.action == "pull-decisions":
                r = remote.pull_decisions(svc, args.server, args.repo)
                print(f"imported {r['added']} decision(s) and {r['approvals']} approval(s) for {args.repo}"
                      + (f"; {r['skipped']} skipped" if r["skipped"] else ""))
            else:
                if not args.file:
                    raise ValueError("usage: contextguard remote push-result <scan.json> --repo NAME")
                with open(args.file, encoding="utf-8") as fh:
                    scan = json.load(fh)
                r = remote.push_result(args.server, args.repo, scan, args.pr, args.sha, args.ref, args.run_url)
                print(f"reported to the server as {r['id']}: {r['gate'].get('summary')}")
        except (ValueError, RuntimeError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        return 0
    if args.cmd == "memory" and args.action == "export":
        if not args.repo:
            raise SystemExit("usage: contextguard memory export --repo NAME [--json FILE]")
        text = json.dumps(svc.export_decisions(args.repo), indent=2, default=str)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            print(text)
        return 0
    if args.cmd == "memory" and args.action == "import":
        if not args.arg:
            raise SystemExit("usage: contextguard memory import <file>")
        try:
            with open(args.arg, encoding="utf-8") as fh:
                r = svc.import_decisions(json.load(fh), origin=os.path.basename(args.arg))
        except (ValueError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(f"imported {r['added']} decision(s) and {r['approvals']} approval(s)" + (f"; {r['skipped']} skipped" if r["skipped"] else ""))
        return 0
    if args.cmd == "memory":
        if args.action == "history" and not (args.arg or "").isdigit():
            raise SystemExit("usage: contextguard memory history <id>")
        rows = svc.memory.history(int(args.arg)) if args.action == "history" else svc.memory.all()
        for d in rows:
            print(f"#{d['id']:<3} {d['created_at'][:19]} {d['action']:16} {d['disposition']:15} {d['rule_id']:13} {d['file']}  by {d['reviewer']}"
                  f"{'  supersedes #' + str(d['supersedes_id']) if d['supersedes_id'] else ''}"
                  f"{'  related #' + str(d['related_prior_id']) if d['related_prior_id'] else ''}")
        return 0
    if args.cmd == "fix":
        out = svc.editor_fix(args.scan_id, args.fingerprint)
        text = json.dumps(out, indent=2, default=str)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            print(text)
        return 0
    if args.cmd == "audit":
        v = svc.store.verify_audit_chain()
        if v["ok"]:
            legacy = f" ({v['legacy_unchained']} legacy unchained)" if v["legacy_unchained"] else ""
            print(f"audit chain OK: {v['checked']} entries verified{legacy}; head {v['head']}")
            return 0
        print(f"audit chain BROKEN at entry #{v['first_bad_id']}: {v['reason']}", file=sys.stderr)
        return 1
    if args.cmd == "pipeline":
        ok = False
        for ev in pipeline.run(svc, args.repo, args.patch, auto_remediate=not args.no_remediate):
            mark = {"passed": "✔", "failed": "✘", "info": "ℹ"}.get(ev["status"], "·")
            print(f"{mark} [{ev['stage']}] {ev['title']}")
            if ev["stage"] == "feedback":
                print("\n".join("    " + l for l in ev["detail"].splitlines()[:14]))
            elif ev["detail"]:
                print(f"    {ev['detail'][:220]}")
            ok = ev["stage"] == "done" and ev["status"] == "passed"
        return 0 if ok else 1
    local = os.path.isdir(args.target)
    if args.repo_name:
        from .service import NAME_RE
        if not NAME_RE.match(args.repo_name):
            raise SystemExit("--repo-name: letters, digits, '.', '_' or '-'")
    repo = args.repo_name or (os.path.basename(os.path.abspath(args.target)) if local else args.target)
    if args.cmd == "full":
        scan = svc.scan_full(repo, actor="cli", source_dir=os.path.abspath(args.target) if local else None)
    else:
        patch_name = patch_text = None
        if args.patch:
            if os.path.exists(args.patch):
                patch_text = open(args.patch, encoding="utf-8").read()
            else:
                patch_name = args.patch
        scan = svc.scan_diff(repo, patch_name=patch_name, patch_text=patch_text, base_ref=args.base, head_ref=args.head,
                             staged=args.staged, actor="cli", base_dir=os.path.abspath(args.target) if local else None)
    _print_scan(scan, args.limit)
    _write_outputs(scan, args)
    return 0 if args.no_gate or scan["gate"]["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
