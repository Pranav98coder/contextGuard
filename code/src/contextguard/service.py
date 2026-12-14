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

from . import gitrepos, llm, policy, reporting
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
        for d in ("workspaces", "repos", "deployments", "archives", "git"):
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
        return (("archive", os.path.join(self.data_dir, "archives")), ("git", os.path.join(self.data_dir, "git")),
                ("uploaded", os.path.join(self.data_dir, "repos")), ("sample", os.path.join(self.samples_dir, "repos")))

    def repos(self) -> list[dict]:
        out = []
        for source, base in self._repo_bases():
            if not os.path.isdir(base):
                continue
            for name in sorted(os.listdir(base)):
                p = os.path.join(base, name)
                if os.path.isdir(p) and not any(r["name"] == name for r in out) and ".tmp-" not in name:
                    r = {"name": name, "source": source, "files": len(iter_repo_files(p)),
                         "default": name == DEFAULT_REPO, "read_only": source == "archive"}
                    if source == "git":
                        try:
                            r["git"] = gitrepos.info(p)
                        except ValueError as e:
                            r["git"] = {"error": str(e)}
                    out.append(r)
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

    def _git_repo_path(self, name: str) -> str:
        p = self.repo_path(name)
        if os.path.dirname(p) != os.path.join(self.data_dir, "git"):
            raise ValueError(f"'{name}' was not added from Git (only those can be fetched or compared by branch)")
        return p

    def add_git_repo(self, url: str, name: str | None = None, branch: str | None = None, actor: str = "admin") -> dict:
        """Clone a repository from a Git host (admins only: fix verification later runs its tests)."""
        url = gitrepos.check_url(url)
        name = (name or "").strip() or gitrepos.name_from_url(url)
        if not NAME_RE.match(name):
            raise ValueError("invalid repository name")
        if any(r["name"] == name for r in self.repos()):
            raise ValueError(f"a repository called '{name}' already exists; choose another name")
        dest = os.path.join(self.data_dir, "git", name)
        gitrepos.clone(url, dest, branch or None, max_mb=MAX_UPLOAD_MB * 4)
        meta = gitrepos.info(dest)
        self.store.audit(actor, "repo.git_added", summary=f"{name} from {meta['url']} ({meta['branch']} @ {meta['head']['sha'][:10]})")
        return {"name": name, "files": len(iter_repo_files(dest)), "git": meta}

    def fetch_git_repo(self, name: str, actor: str = "developer") -> dict:
        out = gitrepos.fetch(self._git_repo_path(name))
        self.store.audit(actor, "repo.git_fetched", summary=f"{name}: {out['new_commits']} new commit(s), {out['branch']} @ {out['after'][:10]}")
        return {"name": name, **out}

    def git_branches(self, name: str) -> list[dict]:
        return gitrepos.branches(self._git_repo_path(name))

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
        src = self.repo_path(repo) if base_dir is None else base_dir
        refs = None
        if base_ref and not staged:
            # a branch comparison judges what the head branch changed since it left the base branch (like a pull
            # request): the base tree is their merge-base, so later commits on the base branch are not "the change"
            base_sha = gitrepos.resolve(src, base_ref)
            head_sha = gitrepos.resolve(src, head_ref) if head_ref else None
            start = gitrepos.merge_base(src, base_sha, head_sha) if head_sha else base_sha
            refs = {"base_ref": base_ref, "head_ref": head_ref, "base_sha": base_sha, "head_sha": head_sha, "merge_base": start}
            if label is None and not patch_name and head_ref:
                label = f"Diff analysis of {head_ref} against {base_ref} on {repo}"
        sid = self._new_id("diff")
        if patch_name:
            patch_text = self.patch_text(patch_name, repo)
        base = self._ws(sid, "base")
        if staged:
            git_export(src, "HEAD", base)
            patch_text = git_diff(src, "HEAD", staged=True)
        elif refs:
            git_export(src, refs["merge_base"], base)
            patch_text = git_diff(src, refs["merge_base"], head_sha)
        else:
            copy_repo(src, base)
        if not patch_text or not patch_text.strip():
            raise ValueError("a patch, a commit range or a diff is required")
        head = copy_repo(base, self._ws(sid, "head"))
        apply_patch(head, patch_text)
        r = analyze_diff(base, head, patch_text, CONTEXT_BUDGET)
        extra = {"diff": r["diff"], "context": r["context"], "patch": patch_text, "patch_name": patch_name, "parent": parent}
        if refs:
            extra["refs"] = refs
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

    def _require_workspace(self, scan: dict) -> str:
        head = self._ws(scan["id"], "head")
        if scan.get("mode") == "ci" or not os.path.isdir(head):
            raise ValueError("this scan has no workspace on this server (it was reported by CI or its workspace was "
                             "cleaned up): fixes and re-scans need a scan run here; record decisions as usual")
        return head

    def rescan(self, scan_id: str, actor: str = "engineer") -> dict:
        scan = self.get_scan(scan_id)
        head = self._require_workspace(scan)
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
        return propose_fix(f, self._require_workspace(scan))

    def verify(self, scan_id: str, fp: str, actor: str = "engineer") -> dict:
        scan, f = self.finding(scan_id, fp)
        head = self._require_workspace(scan)
        prop = self.propose(scan_id, fp)
        res = verify_fix(f, head, prop)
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
        head = self._require_workspace(scan)
        base = self._ws(scan_id, "base") if scan["mode"] == "diff" else self.repo_path(scan["repo"])
        return make_patch(base, head)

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

    # ------------------------------------------------------------- CI results
    def ingest_ci_result(self, payload: dict, actor: str = "ci") -> dict:
        """Store a scan the CI security gate ran (`contextguard diff ... --json`) so reviewers see every pull request
        here. Decision memory and the policy are re-applied by this server; CI's own verdict is kept beside it."""
        if not isinstance(payload, dict):
            raise ValueError("expected a JSON object")
        repo = str(payload.get("repo") or "")
        if not NAME_RE.match(repo):
            raise ValueError("repo: a repository name (letters, digits, '.', '_' or '-')")
        scan = payload.get("scan")
        if not isinstance(scan, dict) or not isinstance(scan.get("findings"), list):
            raise ValueError("scan: the JSON written by 'contextguard diff --json'")
        if len(scan["findings"]) > 5000:
            raise ValueError("too many findings")
        findings = []
        for i, f in enumerate(scan["findings"]):
            ok = (isinstance(f, dict) and all(isinstance(f.get(k), str) and f.get(k) for k in ("rule_id", "file", "fingerprint", "title", "location"))
                  and f.get("severity") in SEVERITY_ORDER and f.get("status") in ALL_STATUSES
                  and isinstance(f.get("confidence"), (int, float)) and 0 <= f["confidence"] <= 1)
            if not ok:
                raise ValueError(f"finding {i} is not a ContextGuard finding")
            f = {k: v for k, v in f.items() if k not in ("memory", "review")}
            f.setdefault("match_key", "")
            findings.append(f)
        pr = payload.get("pr")
        if pr is not None and (not isinstance(pr, int) or pr < 1):
            raise ValueError("pr: a pull request number")
        sha = str(payload.get("sha") or "")
        if sha and not re.match(r"^[0-9a-f]{7,64}$", sha):
            raise ValueError("sha: a commit id")
        run_url = str(payload.get("run_url") or "")
        if run_url and not re.match(r"^https://[\w.:/%?=&~+-]{1,500}$", run_url):
            raise ValueError("run_url: an https:// link to the CI run")
        ref = str(payload.get("ref") or "")[:200]
        g = scan.get("gate") if isinstance(scan.get("gate"), dict) else {}
        reported = {k: g.get(k) for k in ("status", "passed", "summary", "policy", "policy_version", "policy_sha256")}
        reported["blocking"] = len(g.get("blocking") or [])
        meta = scan.get("meta") if isinstance(scan.get("meta"), dict) else {}
        ci = {"pr": pr, "sha": sha or None, "ref": ref or None, "run_url": run_url or None, "reported_by": actor,
              "reported_gate": reported, "original_id": str(scan.get("id") or "")[:80]}
        diff = scan.get("diff") if isinstance(scan.get("diff"), list) else []
        label = f"CI: pull request #{pr} on {repo}" if pr else f"CI: {ref or sha[:10] or 'change'} on {repo}"
        out = self._finish(self._new_id("ci"), "ci", repo, label, findings, meta, {"ci": ci, "diff": diff}, actor)
        return {"id": out["id"], "repo": repo, "label": label, "gate": out["gate"], "ci": ci, "summary": out["summary"]}

    def ci_results(self, limit: int = 50) -> list[dict]:
        out = []
        for s in self.store.list_scans(limit, mode="ci"):
            scan = self.get_scan(s["id"])
            out.append({**s, "ci": scan.get("ci"), "gate": {k: scan["gate"].get(k) for k in ("status", "passed", "summary")},
                        "blocking": len(scan["gate"].get("blocking") or [])})
        return out

    # ------------------------------------------------ decisions for the CI gate
    def export_decisions(self, repo: str) -> dict:
        """The current engineer decisions that can apply to `repo`, with their approvals, for the CI gate to import
        (historical precedents are left out: every installation seeds those itself)."""
        if not NAME_RE.match(repo or ""):
            raise ValueError("invalid repository name")
        out = []
        for d in self.memory.active():
            scope_repos = (d.get("scope") or {}).get("repos") or []
            if (d.get("pattern") or {}).get("kind") == "historical" or (scope_repos and repo not in scope_repos):
                continue
            out.append({k: d.get(k) for k in ("id", "finding_fingerprint", "match_key", "rule_id", "repo", "file", "symbol", "line",
                                              "snippet", "pattern", "disposition", "approval_status", "external_id", "source",
                                              "comment", "evidence", "scope", "reviewer", "created_at", "valid_until", "action")}
                       | {"approvals": [{k: a[k] for k in ("approver", "verdict", "comment", "created_at")} for a in d["approvals"]]})
        return {"format": "contextguard-decisions/1", "repo": repo, "exported_at": now(), "decisions": out}

    def import_decisions(self, data: dict, origin: str = "server", actor: str = "cli") -> dict:
        """Add exported decisions (and their approvals) to this installation's memory. Each keeps its reviewer,
        approvers and dates; importing the same export twice adds nothing new."""
        if not isinstance(data, dict) or data.get("format") != "contextguard-decisions/1":
            raise ValueError("not a ContextGuard decision export (format contextguard-decisions/1)")
        added = approvals = skipped = 0
        for d in data.get("decisions") or []:
            ext = d.get("external_id") or f"{origin}#{d.get('id')}"
            mine = self.memory.by_external_id(ext)
            try:
                if mine is None:
                    finding = {"fingerprint": d["finding_fingerprint"], "match_key": d.get("match_key"), "rule_id": d["rule_id"],
                               "file": d.get("file"), "symbol": d.get("symbol"), "line": d.get("line"), "snippet": d.get("snippet"),
                               "pattern": d.get("pattern") or {}}
                    mine = self.memory.record(finding, d["disposition"], d["reviewer"], d.get("comment") or "", d.get("evidence"),
                                              d.get("scope"), d.get("valid_until"), d.get("action") or "recorded", repo=d.get("repo"),
                                              created_at=d.get("created_at"), approval_status=d.get("approval_status") or "approved",
                                              external_id=ext, source=d.get("source") or "engineer")
                    added += 1
                have = {(a["approver"], a["verdict"], a["created_at"]) for a in mine["approvals"]}
                for a in d.get("approvals") or []:
                    if (a["approver"], a["verdict"], a["created_at"]) not in have:
                        self.memory.approve(mine["id"], a["approver"], a["verdict"], a.get("comment") or "", created_at=a["created_at"])
                        approvals += 1
            except (KeyError, TypeError, ValueError, LookupError):
                skipped += 1
        self.store.audit(actor, "memory.imported", summary=f"{added} decision(s), {approvals} approval(s) from {origin}"
                                                            + (f"; {skipped} skipped" if skipped else ""))
        return {"added": added, "approvals": approvals, "skipped": skipped}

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
