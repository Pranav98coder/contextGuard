"""REST API (FastAPI) + static React UI.

Login is on by default (see auth.py): every /api route except /api/health and /api/auth/login needs a
signed-in user (or an API token, `Authorization: Bearer cgt_...`, for automation such as the CI gate), and each route
names the least role it needs. Identities recorded by the app (decision reviewer, approver, audit actor) come from the
session or token, never from the request body. CG_AUTH=off is a local single-user mode.
"""
from __future__ import annotations

import json
import os
import threading
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import __version__, auth, gitrepos, llm, pipeline
from .memory import DISPOSITIONS
from .policy import load_policy
from .rules import RULES
from .service import NotFound, Service
from .settings import FRONTEND_DIST

COOKIE = "cg_session"
PUBLIC_API = {"/api/health", "/api/auth/login"}
CORS_ORIGINS = [o for o in (os.environ.get("CG_CORS_ORIGINS") or "http://localhost:5173").split(",") if o]

@asynccontextmanager
async def lifespan(_app):
    if auth.enabled():
        svc()  # create the first admin at start-up, so its password file / log line exists before anyone signs in
    yield


app = FastAPI(title="ContextGuard API", version=__version__, lifespan=lifespan,
              description="Adaptive context-aware vulnerability detection and remediation.")
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["*"], allow_headers=["*"])
_svc: Service | None = None
_svc_lock = threading.Lock()


def _bootstrap(s: Service) -> None:
    if auth.enabled():
        msg = auth.bootstrap_admin(s.accounts, s.data_dir)
        if msg:
            print(msg, flush=True)


def svc() -> Service:
    global _svc
    if _svc is None:
        with _svc_lock:  # sync endpoints run in a thread pool: initialise (and seed) exactly once
            if _svc is None:
                s = Service()
                _bootstrap(s)
                _svc = s
    return _svc


def set_service(s: Service) -> None:
    global _svc
    _bootstrap(s)
    _svc = s


def _same_origin(request: Request) -> bool:
    """Browsers send Origin on cross-site POSTs; refuse those (the session cookie is SameSite=Strict as well)."""
    origin = request.headers.get("origin")
    if not origin:
        return True  # not a browser (CLI, scripts) or a same-origin GET-style request
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    allowed = {f"http://{host}", f"https://{host}", *CORS_ORIGINS}
    return origin in allowed


@app.middleware("http")
async def security_guard(request: Request, call_next):
    if request.scope["path"].startswith("/api/v1/"):
        # versioned alias: /api/v1/<x> is served by /api/<x>
        request.scope["path"] = "/api/" + request.scope["path"][len("/api/v1/"):]
    path = request.scope["path"]
    request.state.user = None
    if path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin(request):
        return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
    if auth.enabled() and path.startswith("/api/") and path not in PUBLIC_API and request.method != "OPTIONS":
        authz = request.headers.get("authorization") or ""
        if authz[:7].lower() == "bearer ":
            user = svc().accounts.user_for_api_token(authz[7:].strip())
            if user is None:
                return JSONResponse({"detail": "invalid, expired or revoked API token"}, status_code=401)
        else:
            user = svc().accounts.user_for(request.cookies.get(COOKIE))
            if user is None:
                return JSONResponse({"detail": "sign in required"}, status_code=401)
        request.state.user = user
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def require_role(role: str):
    """FastAPI dependency (use as Depends(require_role("developer"))): the signed-in user if their role is at least
    `role`; None in local single-user mode."""
    def dep(request: Request) -> dict | None:
        if not auth.enabled():
            return None
        user = request.state.user
        if user is None:
            raise HTTPException(401, "sign in required")
        if not auth.allows(user["role"], role):
            raise HTTPException(403, f"this needs the {role} role; you are signed in as {user['role']}")
        return user
    return dep


def actor(user: dict | None, fallback: str = "engineer") -> str:
    return user["username"] if user else fallback


def identity(user: dict | None, typed: str | None, what: str) -> str:
    """With login on the identity is the signed-in user; in single-user mode it is the typed name."""
    if user:
        return user["username"]
    if not typed or len(typed.strip()) < 2:
        raise HTTPException(400, f"{what} is required (at least 2 characters)")
    return typed.strip()


@app.exception_handler(NotFound)
async def _nf(_, exc):
    return JSONResponse({"detail": str(exc)}, status_code=404)


@app.exception_handler(ValueError)
async def _ve(_, exc):
    return JSONResponse({"detail": str(exc)}, status_code=400)


class FullScanReq(BaseModel):
    repo: str | None = None  # default: the preferred repository, else the first available


class DiffScanReq(BaseModel):
    repo: str | None = None
    patch_name: str | None = None
    patch_text: str | None = Field(None, max_length=2_000_000)
    base_ref: str | None = Field(None, max_length=200)   # compare branches: e.g. origin/main ...
    head_ref: str | None = Field(None, max_length=200)   # ... and origin/feature (a repository added from Git)

    @field_validator("base_ref", "head_ref")
    @classmethod
    def _ref(cls, v):
        return None if v is None else gitrepos.check_ref(v)


class GitRepoReq(BaseModel):
    url: str = Field(..., max_length=500)
    name: str | None = Field(None, pattern=r"^([A-Za-z0-9][A-Za-z0-9._-]{0,63})?$")
    branch: str | None = Field(None, max_length=200)


class TokenReq(BaseModel):
    username: str = Field(..., max_length=64)
    name: str = Field(..., max_length=60)
    role: str = Field("developer", pattern=r"^(viewer|developer)$")
    days: int = Field(90, ge=1, le=365)


class DecisionReq(BaseModel):
    disposition: str
    reviewer: str | None = Field(None, max_length=120)  # ignored when login is on: the signed-in user is the reviewer
    comment: str = Field("", max_length=4000)
    evidence: dict[str, Any] | None = None
    scope: dict[str, Any] | None = None
    valid_until: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    prior_id: int | None = None


class ApprovalReq(BaseModel):
    approver: str | None = Field(None, max_length=120)  # ignored when login is on
    verdict: str = Field("approved", pattern=r"^(approved|rejected)$")
    comment: str = Field("", max_length=4000)


class LoginReq(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=256)


class PasswordReq(BaseModel):
    current_password: str = Field(..., max_length=256)
    new_password: str = Field(..., max_length=256)


class NewUserReq(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=256)
    role: str = Field(..., pattern=r"^(viewer|developer|approver|admin)$")
    display_name: str | None = Field(None, max_length=80)


class UserUpdateReq(BaseModel):
    role: str | None = Field(None, pattern=r"^(viewer|developer|approver|admin)$")
    disabled: bool | None = None
    password: str | None = Field(None, max_length=256)


# ------------------------------------------------------------------ health and session
@app.get("/health")
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "llm": llm.provider()}


@app.get("/api/auth/me")
def me(user=Depends(require_role("viewer"))):
    """Who is signed in (401 when nobody is: the dashboard then shows its sign-in page)."""
    return {"auth_enabled": auth.enabled(), "user": user}


def _secure_cookie(request: Request) -> bool:
    mode = (os.environ.get("CG_COOKIE_SECURE") or "auto").lower()
    if mode in ("1", "true", "yes", "on"):
        return True
    if mode in ("0", "false", "no", "off"):
        return False
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"


@app.post("/api/auth/login")
def login(req: LoginReq, request: Request, response: Response):
    if not auth.enabled():
        raise HTTPException(400, "login is turned off (CG_AUTH=off): local single-user mode")
    s = svc()
    try:
        token, user = s.accounts.login(req.username, req.password)
    except auth.AuthError as e:
        s.store.audit(req.username.strip().lower()[:64] or "-", "auth.login_failed", summary=str(e))
        raise HTTPException(401, str(e)) from None
    s.store.audit(user["username"], "auth.login", summary=f"signed in ({user['role']})")
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=_secure_cookie(request),
                        max_age=int(auth.session_hours() * 3600), path="/")
    return {"user": user}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user=Depends(require_role("viewer"))):
    svc().accounts.logout(request.cookies.get(COOKIE))
    if user:
        svc().store.audit(user["username"], "auth.logout")
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.post("/api/auth/password")
def change_password(req: PasswordReq, response: Response, user=Depends(require_role("viewer"))):
    if not user:
        raise HTTPException(400, "login is turned off (CG_AUTH=off)")
    s = svc()
    try:
        s.accounts.login(user["username"], req.current_password)
    except auth.AuthError:
        raise HTTPException(400, "current password is wrong") from None
    s.accounts.set_password(user["username"], req.new_password)  # also ends every session of this user
    s.store.audit(user["username"], "user.password_changed", summary="changed own password")
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True, "detail": "password changed; sign in again"}


# ------------------------------------------------------------------ users (admin)
@app.get("/api/users")
def users(user=Depends(require_role("admin"))):
    return svc().accounts.list()


@app.post("/api/users")
def create_user(req: NewUserReq, user=Depends(require_role("admin"))):
    s = svc()
    u = s.accounts.create(req.username, req.password, req.role, req.display_name)
    s.store.audit(actor(user), "user.created", summary=f"{u['username']} ({u['role']})")
    return u


@app.post("/api/users/{username}")
def update_user(username: str, req: UserUpdateReq, user=Depends(require_role("admin"))):
    s = svc()
    try:
        u = s.accounts.get(username)
        if u is None:
            raise LookupError(username)
        if req.role is not None and req.role != u["role"]:
            u = s.accounts.set_role(username, req.role)
            s.store.audit(actor(user), "user.role_changed", summary=f"{username} -> {req.role}")
        if req.disabled is not None and req.disabled != u["disabled"]:
            u = s.accounts.set_disabled(username, req.disabled)
            s.store.audit(actor(user), "user.disabled" if req.disabled else "user.enabled", summary=username)
        if req.password:
            u = s.accounts.set_password(username, req.password)
            s.store.audit(actor(user), "user.password_reset", summary=username)
    except LookupError:
        raise HTTPException(404, f"user '{username}' not found") from None
    return u


@app.get("/api/tokens")
def tokens(user=Depends(require_role("admin"))):
    return svc().accounts.list_tokens()


@app.post("/api/tokens")
def create_token(req: TokenReq, user=Depends(require_role("admin"))):
    """Create an API token for automation. The token is in this response only; it is stored as a hash."""
    s = svc()
    try:
        token, rec = s.accounts.create_token(req.username, req.name, req.role, req.days, created_by=actor(user, "admin"))
    except LookupError:
        raise HTTPException(404, f"user '{req.username}' not found") from None
    s.store.audit(actor(user, "admin"), "token.created", summary=f"'{rec['name']}' for {rec['username']} ({rec['role']}, until {rec['expires_at'][:10]})")
    return {"token": token, **rec}


@app.post("/api/tokens/{token_id}/revoke")
def revoke_token(token_id: int, user=Depends(require_role("admin"))):
    s = svc()
    try:
        rec = s.accounts.revoke_token(token_id)
    except LookupError:
        raise HTTPException(404, "token not found") from None
    s.store.audit(actor(user, "admin"), "token.revoked", summary=f"'{rec['name']}' of {rec['username']}")
    return rec


# ------------------------------------------------------------------ read access (viewer)
@app.get("/api/meta")
def meta(user=Depends(require_role("viewer"))):
    return {"version": __version__, "rules": [r.__dict__ for r in RULES.values()], "dispositions": DISPOSITIONS,
            "policy": load_policy(), "llm_provider": llm.provider(), "auth_enabled": auth.enabled()}


@app.get("/api/repos")
def repos(user=Depends(require_role("viewer"))):
    return svc().repos()


@app.post("/api/repos/upload")
async def upload_repo(request: Request, name: str = Query(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"),
                      user=Depends(require_role("admin"))):
    """Upload a repository as a .zip (raw request body, Content-Type: application/zip). Admins only: fix
    verification later runs that repository's tests."""
    out = svc().upload_repo(name, await request.body())
    svc().store.audit(actor(user), "repo.uploaded", summary=name)
    return out


@app.post("/api/repos/git")
def add_git_repo(req: GitRepoReq, user=Depends(require_role("admin"))):
    """Clone a repository from a Git host (https only, allowed hosts in CG_GIT_HOSTS). Admins only, like uploads."""
    return svc().add_git_repo(req.url, req.name, req.branch, actor=actor(user, "admin"))


@app.post("/api/repos/{name}/fetch")
def fetch_git_repo(name: str, user=Depends(require_role("developer"))):
    """Bring a repository added from Git up to date with its remote (every branch)."""
    return svc().fetch_git_repo(name, actor=actor(user, "developer"))


@app.get("/api/repos/{name}/branches")
def git_branches(name: str, user=Depends(require_role("viewer"))):
    return svc().git_branches(name)


@app.get("/api/patches")
def patches(user=Depends(require_role("viewer"))):
    return svc().patches()


@app.get("/api/patches/{name}", response_class=PlainTextResponse)
def patch(name: str, repo: str | None = Query(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"), user=Depends(require_role("viewer"))):
    return svc().patch_text(name, repo)


@app.get("/api/scans")
def scans(user=Depends(require_role("viewer"))):
    return svc().store.list_scans()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, user=Depends(require_role("viewer"))):
    return svc().get_scan(scan_id)


@app.get("/api/scans/{scan_id}/gate")
def gate(scan_id: str, user=Depends(require_role("viewer"))):
    return svc().get_scan(scan_id)["gate"]


@app.get("/api/scans/{scan_id}/workspace-patch", response_class=PlainTextResponse)
def workspace_patch(scan_id: str, user=Depends(require_role("viewer"))):
    return svc().workspace_patch(scan_id)


@app.get("/api/scans/{scan_id}/report/{kind}")
def report(scan_id: str, kind: str, user=Depends(require_role("viewer"))):
    out = svc().report(scan_id, kind)
    if kind == "sarif":
        return JSONResponse(out, headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif"'})
    return PlainTextResponse(out, media_type="text/markdown")


@app.get("/api/scans/{scan_id}/findings/{fp}")
def finding(scan_id: str, fp: str, user=Depends(require_role("viewer"))):
    return svc().finding(scan_id, fp)[1]


@app.get("/api/scans/{scan_id}/findings/{fp}/explain")
def explain(scan_id: str, fp: str, user=Depends(require_role("viewer"))):
    return svc().explain(scan_id, fp)


@app.get("/api/decisions")
def decisions(user=Depends(require_role("viewer"))):
    return svc().memory.all()


@app.get("/api/decisions/review-queue")
def review_queue(user=Depends(require_role("viewer"))):
    return svc().review_queue()


@app.get("/api/decisions/{decision_id}/history")
def decision_history(decision_id: int, user=Depends(require_role("viewer"))):
    h = svc().memory.history(decision_id)
    if not h:
        raise HTTPException(404, "decision not found")
    return h


@app.get("/api/decisions/export")
def export_decisions(repo: str = Query(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"), user=Depends(require_role("viewer"))):
    """Current decisions (with approvals) that can apply to a repository: the CI gate imports these, so a finding
    approved as a false positive here stops blocking pull requests there."""
    return svc().export_decisions(repo)


@app.get("/api/ci/results")
def ci_results(limit: int = 50, user=Depends(require_role("viewer"))):
    return svc().ci_results(min(max(limit, 1), 200))


@app.get("/api/audit")
def audit(limit: int = 200, user=Depends(require_role("viewer"))):
    return svc().store.audit_log(min(limit, 1000))


@app.get("/api/audit/verify")
def audit_verify(user=Depends(require_role("viewer"))):
    """Recompute the audit hash chain; ok=false names the first tampered entry."""
    return svc().store.verify_audit_chain()


# ------------------------------------------------------------------ scans, fixes, decisions (developer)
@app.post("/api/scans/full")
def scan_full(req: FullScanReq, user=Depends(require_role("developer"))):
    return svc().scan_full(req.repo or svc().default_repo(), actor=actor(user))


@app.post("/api/scans/diff")
def scan_diff(req: DiffScanReq, user=Depends(require_role("developer"))):
    return svc().scan_diff(req.repo or svc().default_repo(), patch_name=req.patch_name, patch_text=req.patch_text,
                           base_ref=req.base_ref, head_ref=req.head_ref, actor=actor(user))


MAX_CI_RESULT = 20 * 1024 * 1024


@app.post("/api/ci/results")
async def report_ci_result(request: Request, user=Depends(require_role("developer"))):
    """The CI security gate sends its scan here (`contextguard remote push-result`): {repo, scan, pr, sha, ref, run_url}."""
    if int(request.headers.get("content-length") or 0) > MAX_CI_RESULT:
        raise HTTPException(413, "result too large")
    body = await request.body()
    if len(body) > MAX_CI_RESULT:
        raise HTTPException(413, "result too large")
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(400, "body must be JSON") from None
    return svc().ingest_ci_result(payload, actor=actor(user, "ci"))


@app.post("/api/scans/{scan_id}/rescan")
def rescan(scan_id: str, user=Depends(require_role("developer"))):
    return svc().rescan(scan_id, actor=actor(user))


@app.post("/api/scans/{scan_id}/findings/{fp}/fix")
def propose_fix(scan_id: str, fp: str, user=Depends(require_role("developer"))):
    return svc().propose(scan_id, fp)


@app.post("/api/scans/{scan_id}/findings/{fp}/verify")
def verify_fix(scan_id: str, fp: str, user=Depends(require_role("developer"))):
    return svc().verify(scan_id, fp, actor=actor(user))


@app.post("/api/scans/{scan_id}/findings/{fp}/apply")
def apply_fix(scan_id: str, fp: str, user=Depends(require_role("developer"))):
    return svc().apply_fix(scan_id, fp, actor=actor(user))


@app.post("/api/scans/{scan_id}/findings/{fp}/decisions")
def record_decision(scan_id: str, fp: str, req: DecisionReq, user=Depends(require_role("developer"))):
    reviewer = identity(user, req.reviewer, "reviewer")
    return svc().record_decision(scan_id, fp, req.disposition, reviewer, req.comment, req.evidence, req.scope,
                                 req.valid_until, req.prior_id)


@app.get("/api/pipeline/run")
def run_pipeline(repo: str | None = None, patch: str | None = None, remediate: bool = True, user=Depends(require_role("developer"))):
    """Server-sent events: one event per pipeline stage (real-time developer feedback)."""
    who = actor(user, "developer")

    def stream():
        try:
            for ev in pipeline.run(svc(), repo, patch, auto_remediate=remediate, developer=who):
                yield f"data: {json.dumps(ev, default=str)}\n\n"
        except Exception as exc:  # surface errors to the UI instead of dropping the stream
            yield f"data: {json.dumps({'stage': 'error', 'status': 'failed', 'title': 'Pipeline error', 'detail': str(exc)})}\n\n"
        yield "event: end\ndata: {}\n\n"
    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


# ------------------------------------------------------------------ approvals (approver)
@app.post("/api/decisions/{decision_id}/approvals")
def approve_decision(decision_id: int, req: ApprovalReq, user=Depends(require_role("approver"))):
    """Maker != checker: a different person approves or rejects a recorded decision (400 if it is the same person)."""
    approver = identity(user, req.approver, "approver")
    return svc().approve_decision(decision_id, approver, req.verdict, req.comment)


if os.path.isdir(FRONTEND_DIST):
    app.mount("/assets", StaticFiles(directory=os.path.join(FRONTEND_DIST, "assets")), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        return FileResponse(os.path.join(FRONTEND_DIST, "index.html"))
