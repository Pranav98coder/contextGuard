"""Application service used by the REST API, the CLI and the pipeline."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import secrets
import shutil
import zipfile

from . import llm, policy, reporting
from .diffparse import apply_patch, copy_repo, git_diff, git_export, make_patch
from .diffscan import analyze_diff
from .engine import scan_files
from .memory import DecisionMemory, suggested_claims
from .models import ALL_STATUSES, SEVERITY_ORDER
from .pyindex import iter_repo_files
from .remediation import propose_fix
from .history import find_csv, import_historical
from .settings import CONTEXT_BUDGET, DATA_DIR, DEFAULT_REPO, MAX_UPLOAD_MB, MAX_WORKSPACES, REPO_ARCHIVES_DIR, SAMPLES_DIR
from .auth import Accounts
from .store import Store, now
from .verify import verify_fix

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class NotFound(Exception):
    pass


class Service:
    def __init__(self, data_dir: str | None = None, samples_dir: str | None = None, seed: bool = True,
                 archives_dir: str | None = None):
        self.data_dir = data_dir or DATA_DIR
        self.samples_dir = samples_dir or SAMPLES_DIR
        self.archives_dir = REPO_ARCHIVES_DIR if archives_dir is None else archives_dir
        for d in ("workspaces", "repos", "deployments", "archives"):
            os.makedirs(os.path.join(self.data_dir, d), exist_ok=True)
        self.load_archives()
        db = os.path.join(self.data_dir, "contextguard.db")
        self.store = Store(db)
        self.memory = DecisionMemory(db)
        self.accounts = Accounts(os.path.join(self.data_dir, "auth.db"))
        if seed:
            self.seed_memory()

    # ------------------------------------------------------- repo archives
    def load_archives(self) -> list[str]:
        """Extract repository zips from the archives folder (never modified) into a gitignored working folder."""
        loaded = []
        if not self.archives_dir or not os.path.isdir(self.archives_dir):
            return loaded
        for fn in sorted(os.listdir(self.archives_dir)):
            if not fn.lower().endswith(".zip"):
                continue
            name = re.sub(r"-(main|master)$", "", fn[:-4])
            if not NAME_RE.match(name):
                continue
            dest = os.path.join(self.data_dir, "archives", name)
            if not os.path.isdir(dest):
                with open(os.path.join(self.archives_dir, fn), "rb") as fh:
                    self._extract_zip(fh.read(), dest)
            loaded.append(name)
        return loaded

    # ------------------------------------------------------------------ repos
    def _repo_bases(self):
        return (("archive", os.path.join(self.data_dir, "archives")), ("uploaded", os.path.join(self.data_dir, "repos")),
                ("sample", os.path.join(self.samples_dir, "repos")))

    def repos(self) -> list[dict]:
        out = []
        for source, base in self._repo_bases():
            if not os.path.isdir(base):
                continue
            for name in sorted(os.listdir(base)):
                p = os.path.join(base, name)
                if os.path.isdir(p) and not any(r["name"] == name for r in out):
                    out.append({"name": name, "source": source, "files": len(iter_repo_files(p)),
                                "default": name == DEFAULT_REPO, "read_only": source == "archive"})
        out.sort(key=lambda r: (not r["default"], r["source"] != "archive", r["name"]))
        if out and not out[0]["default"]:
            out[0]["default"] = True  # preferred repository not loaded: fall back to the first available one
        return out

    def default_repo(self) -> str:
        rs = self.repos()
        return rs[0]["name"] if rs else DEFAULT_REPO

    def repo_path(self, name: str) -> str:
        if not NAME_RE.match(name or ""):
            raise ValueError("invalid repository name")
        for _, base in self._repo_bases():
            p = os.path.join(base, name)
            if os.path.isdir(p):
                return p
        raise NotFound(f"repository '{name}' not found")

    def upload_repo(self, name: str, data: bytes) -> dict:
        if not NAME_RE.match(name or ""):
            raise ValueError("invalid repository name")
        if len(data) > MAX_UPLOAD_MB * 1024 * 1024:
            raise ValueError(f"archive larger than {MAX_UPLOAD_MB} MB")
        dest = os.path.join(self.data_dir, "repos", name)
        self._extract_zip(data, dest)
        self.store.audit("engineer", "repo.uploaded", summary=f"{name} ({len(iter_repo_files(dest))} files)")
        return {"name": name, "files": len(iter_repo_files(dest))}

    def _extract_zip(self, data: bytes, dest: str) -> None:
        """Safe extraction: no absolute paths, no '..', no symlinks, bounded size; atomic move into place."""
        tmp = dest + ".tmp-" + secrets.token_hex(3)
        os.makedirs(tmp)
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                members = zf.infolist()
                if len(members) > 20000:
                    raise ValueError("too many files in archive")
                total = 0
                for m in members:
                    name_ = m.filename.replace("\\", "/")
                    if name_.startswith("/") or ".." in name_.split("/") or re.match(r"^[A-Za-z]:", name_):
                        raise ValueError(f"unsafe path in archive: {m.filename}")
                    if (m.external_attr >> 16) & 0o170000 == 0o120000:
                        raise ValueError(f"symlinks are not allowed: {m.filename}")
                    total += m.file_size
                    if total > MAX_UPLOAD_MB * 4 * 1024 * 1024:
                        raise ValueError("archive expands too much (zip bomb protection)")
                    target = os.path.realpath(os.path.join(tmp, name_))
                    if not target.startswith(os.path.realpath(tmp) + os.sep) and target != os.path.realpath(tmp):
                        raise ValueError(f"unsafe path in archive: {m.filename}")
                    if m.is_dir():
                        os.makedirs(target, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with zf.open(m) as src, open(target, "wb") as dst:
                            shutil.copyfileobj(src, dst)
            entries = [e for e in os.listdir(tmp) if not e.startswith("__MACOSX")]
            root = os.path.join(tmp, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(tmp, entries[0])) else tmp
            if os.path.exists(dest):
                shutil.rmtree(dest)
            shutil.move(root, dest)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def patches(self) -> list[dict]:
        """Repository-provided candidate patches (exercises/*.patch) first, then the synthetic fixture patches."""
        out = []
        for r in self.repos():
            ex = os.path.join(self.repo_path(r["name"]), "exercises")
            if not os.path.isdir(ex):
                continue
            req = os.path.join(ex, "feature-request.md")
            desc = ""
            if os.path.exists(req):
                lines = [l.strip() for l in open(req, encoding="utf-8").read().splitlines() if l.strip() and not l.startswith("#")]
                desc = " ".join(lines[:2])
            for fn in sorted(os.listdir(ex)):
                if fn.endswith(".patch"):
                    stem = fn[:-6]
                    out.append({"name": stem, "repo": r["name"], "title": f"{r['name']}: {stem} (repository-provided)",
                                "description": desc, "scenario": "B (diff-based, context-aware)", "source": "repository"})
        idx = os.path.join(self.samples_dir, "patches", "index.json")
        meta = json.load(open(idx)) if os.path.exists(idx) else {"patches": []}
        for p in meta["patches"]:
            if os.path.exists(os.path.join(self.samples_dir, "patches", p["name"] + ".patch")):
                out.append({**p, "repo": meta.get("repo"), "source": "fixture"})
        return out

    def patch_text(self, name: str, repo: str | None = None) -> str:
        if not NAME_RE.match(name or ""):
            raise ValueError("invalid patch name")
        candidates = []
        if repo:
            candidates.append(os.path.join(self.repo_path(repo), "exercises", name + ".patch"))
        candidates.append(os.path.join(self.samples_dir, "patches", name + ".patch"))
        if not repo:
            candidates += [os.path.join(self.repo_path(r["name"]), "exercises", name + ".patch") for r in self.repos()]
        for p in candidates:
            if os.path.exists(p):
                return open(p, encoding="utf-8").read()
        raise NotFound(f"patch '{name}' not found")

    # ------------------------------------------------------------------ scans
    def _new_id(self, mode):
        self._prune_workspaces()
        return f"{mode}-{dt.datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"

    def _prune_workspaces(self) -> None:
        """With CG_MAX_WORKSPACES=N keep only the newest N-1 scan workspaces before creating a new one."""
        if MAX_WORKSPACES <= 0:
            return
        base = os.path.join(self.data_dir, "workspaces")
        ws = sorted((d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d))),
                    key=lambda d: os.path.getmtime(os.path.join(base, d)))
        for d in ws[:max(0, len(ws) - (MAX_WORKSPACES - 1))]:
            shutil.rmtree(os.path.join(base, d), ignore_errors=True)

    def _ws(self, sid, part=""):
        return os.path.join(self.data_dir, "workspaces", sid, part)

    def scan_full(self, repo: str, actor: str = "engineer", label: str | None = None, source_dir: str | None = None) -> dict:
        sid = self._new_id("full")
        head = copy_repo(source_dir or self.repo_path(repo), self._ws(sid, "head"))
        findings, meta = scan_files(head)
        return self._finish(sid, "full", repo, label or f"Full repository scan of {repo}", [f.to_dict() for f in findings], meta, {}, actor)

    def scan_diff(self, repo: str, patch_name: str | None = None, patch_text: str | None = None, base_ref: str | None = None,
                  head_ref: str | None = None, actor: str = "engineer", label: str | None = None, base_dir: str | None = None,
                  parent: str | None = None, staged: bool = False) -> dict:
        sid = self._new_id("diff")
        src = self.repo_path(repo) if base_dir is None else base_dir
        if patch_name:
            patch_text = self.patch_text(patch_name, repo)
        base = self._ws(sid, "base")
        if staged:
            git_export(src, "HEAD", base)
            patch_text = git_diff(src, "HEAD", staged=True)
        elif base_ref:
            git_export(src, base_ref, base)
            patch_text = git_diff(src, base_ref, head_ref)
        else:
            copy_repo(src, base)
        if not patch_text or not patch_text.strip():
            raise ValueError("a patch, a commit range or a diff is required")
        head = copy_repo(base, self._ws(sid, "head"))
        apply_patch(head, patch_text)
        r = analyze_diff(base, head, patch_text, CONTEXT_BUDGET)
        extra = {"diff": r["diff"], "context": r["context"], "patch": patch_text, "patch_name": patch_name, "parent": parent}
        return self._finish(sid, "diff", repo, label or f"Diff analysis of {patch_name or 'submitted diff'} on {repo}",
                            [f.to_dict() for f in r["findings"]], r["meta"], extra, actor)

    def _overlay(self, f: dict, repo: str, pol: dict | None = None) -> None:
        f["memory"] = self.memory.surface(f, repo)
        f["suggested_claims"] = suggested_claims(f)
        exact = [m for m in f["memory"] if m["match_type"] == "exact" and m["applicability"] == "applicable"]
        if exact:
            d = exact[0]["decision"]
            appr = d.get("second_approval") or {"state": "awaiting"}
            exc = (pol or {}).get("exceptions", {})
            needs_checker = bool(exc.get("require_second_approver")) and d["disposition"] in exc.get("honour_dispositions", [])
            if needs_checker and appr["state"] != "approved":
                f["review"] = {"state": "awaiting_approval", "disposition": d["disposition"], "decision_id": d["id"],
                               "reviewer": d["reviewer"], "approval": appr,
                               "label": f"{d['disposition']} by {d['reviewer']} (#{d['id']}) - "
                                        + ("rejected by " + appr["by"] if appr["state"] == "rejected" else
                                           "awaiting approval by a second reviewer (maker ≠ checker)")}
            else:
                f["review"] = {"state": "reviewed", "disposition": d["disposition"], "decision_id": d["id"], "valid_until": d["valid_until"],
                               "reviewer": d["reviewer"], "approved_by": appr.get("by") if appr["state"] == "approved" else None,
                               "label": f"reviewed: {d['disposition']} (#{d['id']}, {d['reviewer']}"
                                        + (f", approved by {appr['by']})" if appr["state"] == "approved" else ")")}
        elif any(m["applicability"] == "applicable" for m in f["memory"]):
            m = next(m for m in f["memory"] if m["applicability"] == "applicable")
            f["review"] = {"state": "awaiting_confirmation", "decision_id": m["decision"]["id"],
                           "label": f"prior decision #{m['decision']['id']} ({m['decision']['disposition']}) surfaced - awaiting engineer confirmation"}
        elif f["memory"]:
            m = f["memory"][0]
            f["review"] = {"state": "needs_human_review", "decision_id": m["decision"]["id"],
                           "label": f"prior decision #{m['decision']['id']} is {m['applicability']} - routed to human review"}
        else:
            f["review"] = {"state": "unreviewed", "label": "unreviewed"}

    def _summarise(self, findings):
        by_status = {s: sum(1 for f in findings if f["status"] == s) for s in ALL_STATUSES}
        by_sev = {s: sum(1 for f in findings if f["severity"] == s and f["status"] not in ("resolved", "likely non-actionable"))
                  for s in SEVERITY_ORDER}
        return {"total": len(findings), "by_status": {k: v for k, v in by_status.items() if v},
                "by_severity": {k: v for k, v in by_sev.items() if v},
                "actionable": sum(1 for f in findings if f["status"] not in ("resolved", "likely non-actionable")),
                "non_actionable": by_status["likely non-actionable"],
                "ai_assisted": sum(1 for f in findings if f.get("origin") == "ai-assisted"),
                "review": {s: sum(1 for f in findings if f.get("review", {}).get("state") == s)
                           for s in ("reviewed", "awaiting_approval", "awaiting_confirmation", "needs_human_review", "unreviewed")}}

    def _finish(self, sid, mode, repo, label, findings, meta, extra, actor) -> dict:
        pol = policy.load_policy()
        for f in findings:
            self._overlay(f, repo, pol)
        inv = meta.get("dependency_inventory") or {}
        precedents = [d for d in self.memory.active() if d["rule_id"] == "SCA-VULN-DEP" and (d.get("pattern") or {}).get("kind") == "historical"]
        for note in inv.get("not_installed_references", []):
            note["precedents"] = [f"{d['external_id']} ({d['disposition']}, {d['approval_status']}): {d['evidence'].get('summary')}"
                                  for d in precedents]
        result = {"id": sid, "mode": mode, "repo": repo, "label": label, "created_at": now(), "meta": meta, **extra,
                  "findings": findings, "summary": self._summarise(findings)}
        result["gate"] = policy.evaluate(findings, meta=meta)
        self.store.save_scan(result)
        self.store.audit(actor, f"scan.{mode}", sid, summary=f"{result['summary']['total']} findings; gate {result['gate'].get('status', 'passed' if result['gate']['passed'] else 'failed').upper()}",
                         policy={k: result["gate"].get(k) for k in ("policy", "policy_version", "policy_sha256")})
        return result

    def refresh(self, scan_id: str) -> dict:
        """Re-overlay decision memory and re-evaluate the gate (after a decision was recorded)."""
        scan = self.get_scan(scan_id)
        pol = policy.load_policy()
        for f in scan["findings"]:
            self._overlay(f, scan["repo"], pol)
        scan["summary"] = self._summarise(scan["findings"])
        scan["gate"] = policy.evaluate(scan["findings"], meta=scan.get("meta"))
        self.store.save_scan(scan)
        return scan

    def get_scan(self, scan_id: str) -> dict:
        s = self.store.get_scan(scan_id)
        if not s:
            raise NotFound(f"scan {scan_id} not found")
        return s

    def finding(self, scan_id: str, fp: str) -> tuple[dict, dict]:
        scan = self.get_scan(scan_id)
        f = next((x for x in scan["findings"] if x["fingerprint"] == fp), None)
        if not f:
            raise NotFound(f"finding {fp} not in scan {scan_id}")
        return scan, f

    def rescan(self, scan_id: str, actor: str = "engineer") -> dict:
        scan = self.get_scan(scan_id)
        head = self._ws(scan_id, "head")
        if scan["mode"] == "full":
            return self.scan_full(scan["repo"], actor, f"Re-scan after remediation ({scan_id})", source_dir=head)
        base = self._ws(scan_id, "base")
        return self.scan_diff(scan["repo"], patch_text=make_patch(base, head), actor=actor, base_dir=base, parent=scan_id,
                              label=f"Re-scan after remediation ({scan_id})")

    # ------------------------------------------------------------ remediation
    def propose(self, scan_id: str, fp: str) -> dict:
        scan, f = self.finding(scan_id, fp)
        if f["status"] == "resolved":
            return {"fixable": False, "explanation": "Finding is already resolved by the change.", "guidance": f["remediation"], "patch": ""}
        return propose_fix(f, self._ws(scan_id, "head"))

    def verify(self, scan_id: str, fp: str, actor: str = "engineer") -> dict:
        scan, f = self.finding(scan_id, fp)
        prop = self.propose(scan_id, fp)
        res = verify_fix(f, self._ws(scan_id, "head"), prop)
        self.store.audit(actor, "remediation.verified", scan_id, fp, summary=f"{f['rule_id']} {f['location']}: {res['verdict']}", result=res)
        return {"proposal": prop, "verification": res}

    def apply_fix(self, scan_id: str, fp: str, actor: str = "engineer", require_verified: bool = True) -> dict:
        out = self.verify(scan_id, fp, actor)
        if require_verified and out["verification"].get("verdict") != "verified":
            out["applied"] = False
            return out
        for rel, content in out["proposal"]["files"].items():
            with open(os.path.join(self._ws(scan_id, "head"), rel), "w", encoding="utf-8") as fh:
                fh.write(content)
        _, f = self.finding(scan_id, fp)
        self.store.audit(actor, "remediation.applied", scan_id, fp, summary=f"{f['rule_id']} {f['location']} patched", patch=out["proposal"]["patch"])
        out["applied"] = True
        return out

    def editor_fix(self, scan_id: str, fp: str) -> dict:
        """Propose + verify a fix and return it with before/after file contents, so an editor can show the diff and
        apply it only if the file on disk still matches `before`. Nothing is written to the developer's files here."""
        out = self.verify(scan_id, fp, actor="editor")
        prop, v = out["proposal"], out["verification"]
        head = self._ws(scan_id, "head")
        files = {}
        for rel, after in prop.get("files", {}).items():
            p = os.path.join(head, rel)
            before = open(p, encoding="utf-8").read() if os.path.exists(p) else ""
            files[rel] = {"before": before, "after": after}
        return {"scan_id": scan_id, "fingerprint": fp, "fixable": bool(prop.get("fixable")),
                "verified": v.get("verdict") == "verified", "verdict": v.get("verdict"), "explanation": prop.get("explanation", ""),
                "guidance": prop.get("guidance", ""), "patch": prop.get("patch", ""), "files": files,
                "reasons": v.get("reasons", [])}

    def workspace_patch(self, scan_id: str) -> str:
        """Everything applied to the workspace so far (the remediation patch to commit)."""
        scan = self.get_scan(scan_id)
        base = self._ws(scan_id, "base") if scan["mode"] == "diff" else self.repo_path(scan["repo"])
        return make_patch(base, self._ws(scan_id, "head"))

    # -------------------------------------------------------------- decisions
    def record_decision(self, scan_id: str, fp: str, disposition: str, reviewer: str, comment: str = "",
                        evidence: dict | None = None, scope: dict | None = None, valid_until: str | None = None,
                        prior_id: int | None = None, action: str | None = None) -> dict:
        scan, f = self.finding(scan_id, fp)
        supersedes = related = None
        if prior_id is not None:
            prior = self.memory.get(prior_id)
            if not prior:
                raise NotFound(f"decision {prior_id} not found")
            action = action or ("confirmed_prior" if disposition == prior["disposition"] else "rejected_prior")
            related = prior_id
            if prior["finding_fingerprint"] == fp:
                supersedes = prior_id
            if (prior.get("pattern") or {}).get("kind") == "historical":
                # adopting a precedent from another system: the new decision is about THIS repo and finding
                if evidence is None:
                    evidence = {"claims": f.get("suggested_claims", []), "precedent": prior.get("external_id")}
                if scope is None:
                    scope = {"repos": [scan["repo"]], "paths": [f["file"]]}
            if evidence is None:
                evidence = prior.get("evidence")
            if scope is None:
                scope = prior.get("scope")
        else:
            current = self.memory.for_fingerprint(fp)
            if current:
                supersedes, action = current[-1]["id"], action or "reclassified"
        if evidence is None:
            evidence = {"claims": f.get("suggested_claims", [])}
        d = self.memory.record(f, disposition, reviewer, comment, evidence, scope, valid_until, action or "recorded",
                               supersedes, related, scan["repo"], scan_id)
        self.store.audit(reviewer, f"decision.{d['action']}", scan_id, fp,
                         summary=f"#{d['id']} {disposition} for {f['rule_id']} {f['location']}" + (f" (prior #{prior_id})" if prior_id else ""))
        updated = self.refresh(scan_id)
        return {"decision": d, "lineage": self.memory.history(d["id"]), "scan": {"id": scan_id, "gate": updated["gate"], "summary": updated["summary"]}}

    def approve_decision(self, decision_id: int, approver: str, verdict: str = "approved", comment: str = "") -> dict:
        """Second-person approval (maker != checker). Refused when the approver recorded the decision."""
        try:
            d = self.memory.approve(decision_id, approver, verdict, comment)
        except LookupError as e:
            raise NotFound(str(e)) from None
        self.store.audit(approver, f"decision.{verdict}", d.get("source_scan_id"), d["finding_fingerprint"],
                         summary=f"#{decision_id} {d['disposition']} for {d['rule_id']} {d['file']} {verdict} "
                                 f"(recorded by {d['reviewer']})", comment=comment)
        out = {"decision": d}
        if d.get("source_scan_id") and self.store.get_scan(d["source_scan_id"]):
            s = self.refresh(d["source_scan_id"])
            out["scan"] = {"id": s["id"], "gate": s["gate"], "summary": s["summary"]}
        return out

    def review_queue(self) -> list[dict]:
        seen, out = set(), []
        for s in self.store.list_scans(30):
            scan = self.get_scan(s["id"])
            for f in scan["findings"]:
                st = f.get("review", {}).get("state")
                if st in ("needs_human_review", "awaiting_confirmation", "awaiting_approval") and f["fingerprint"] not in seen:
                    seen.add(f["fingerprint"])
                    out.append({"scan_id": scan["id"], "repo": scan["repo"], "fingerprint": f["fingerprint"], "rule_id": f["rule_id"],
                                "title": f["title"], "location": f["location"], "severity": f["severity"], "status": f["status"],
                                "queue": st, "memory": f["memory"][:3]})
        return out

    def seed_memory(self, path: str | None = None) -> int:
        """Historical precedents from each repo's historical_findings.csv, then the synthetic fixture decisions."""
        n = 0
        for r in self.repos():
            csv_path = find_csv(self.repo_path(r["name"]))
            if csv_path:
                k = import_historical(self.memory, csv_path)
                if k:
                    self.store.audit("system", "memory.seeded", summary=f"{k} historical records imported from {r['name']}/"
                                     "participant_reference/historical_findings.csv")
                n += k
        return n + self._seed_fixture(path)

    def _seed_fixture(self, path: str | None = None) -> int:
        path = path or os.path.join(self.samples_dir, "reviewed_findings.json")
        if not os.path.exists(path) or any(d["action"] == "seeded" and d.get("source") == "engineer" for d in self.memory.all()):
            return 0  # idempotent: seed once per database
        seeds = json.load(open(path))["decisions"]
        need_scan = [s for s in seeds if "select" in s]
        findings = []
        if need_scan:
            try:
                fs, _ = scan_files(self.repo_path("acme-orders"))
                findings = [f.to_dict() for f in fs]
            except NotFound:
                findings = []
        n = 0
        for s in seeds:
            if "select" in s:
                sel = s["select"]
                f = next((x for x in findings if all(x.get(k) == v for k, v in sel.items())), None)
                if not f:
                    continue
                repo = "acme-orders"
            else:
                f = {**s["pattern"], "fingerprint": "", "line": 0}
                repo = s.get("repo")
            d = self.memory.record(f, s["disposition"], s["reviewer"], s.get("comment", ""), s.get("evidence"), s.get("scope"),
                                   s.get("valid_until"), "seeded", repo=repo, created_at=s.get("created_at"))
            if s.get("approved_by"):
                self.memory.approve(d["id"], s["approved_by"], "approved", "seeded approval", created_at=s.get("created_at"))
            n += 1
        self.store.audit("system", "memory.seeded", summary=f"{n} synthetic reviewed findings loaded")
        return n

    # ---------------------------------------------------------------- reports
    def explain(self, scan_id: str, fp: str) -> dict:
        return llm.explain(self.finding(scan_id, fp)[1])

    def report(self, scan_id: str, kind: str):
        scan = self.get_scan(scan_id)
        if kind == "sarif":
            return reporting.sarif(scan)
        if kind == "pr-comment":
            return reporting.pr_comment(scan)
        if kind == "traceability":
            fps = {f["fingerprint"] for f in scan["findings"]}
            decisions = [d for d in self.memory.all() if d["finding_fingerprint"] in fps or d["source_scan_id"] == scan_id]
            audit = [a for a in self.store.audit_log(500) if a["scan_id"] == scan_id][::-1]
            return reporting.traceability(scan, decisions, audit)
        raise ValueError("unknown report kind")
