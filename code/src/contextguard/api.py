"""REST API (FastAPI) + static React UI."""
from __future__ import annotations

import json
import os
import secrets
import threading
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, llm, pipeline
from .memory import DISPOSITIONS
from .policy import load_policy
from .rules import RULES
from .service import NotFound, Service
from .settings import FRONTEND_DIST

app = FastAPI(title="ContextGuard API", version=__version__,
              description="Adaptive context-aware vulnerability detection and remediation.")
app.add_middleware(CORSMiddleware, allow_origins=[o for o in (os.environ.get("CG_CORS_ORIGINS") or "http://localhost:5173").split(",") if o],
                   allow_methods=["*"], allow_headers=["*"])
_svc: Service | None = None
_svc_lock = threading.Lock()


def svc() -> Service:
    global _svc
    if _svc is None:
        with _svc_lock:  # sync endpoints run in a thread pool: initialise (and seed) exactly once
            if _svc is None:
                _svc = Service()
    return _svc


def set_service(s: Service) -> None:
    global _svc
    _svc = s


@app.middleware("http")
async def api_token_guard(request: Request, call_next):
    """Optional shared-token protection (set CG_API_TOKEN). Health and the static UI stay public."""
    if request.scope["path"].startswith("/api/v1/"):
        # versioned alias (GUIDE 1.4): /api/v1/<x> is served by /api/<x>
        request.scope["path"] = "/api/" + request.scope["path"][len("/api/v1/"):]
    token = os.environ.get("CG_API_TOKEN")
    if token and request.url.path.startswith("/api/") and request.scope["path"] != "/api/health":
        given = request.headers.get("x-api-token") or request.query_params.get("token") or ""
        if not secrets.compare_digest(given, token):
            return JSONResponse({"detail": "missing or invalid API token"}, status_code=401)
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp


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
    base_ref: str | None = Field(None, pattern=r"^[\w./~^-]{1,100}$")
    head_ref: str | None = Field(None, pattern=r"^[\w./~^-]{1,100}$")


class DecisionReq(BaseModel):
    disposition: str
    reviewer: str = Field(..., min_length=2, max_length=120)
    comment: str = Field("", max_length=4000)
    evidence: dict[str, Any] | None = None
    scope: dict[str, Any] | None = None
    valid_until: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    prior_id: int | None = None


@app.get("/health")
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "llm": llm.provider()}


@app.get("/api/meta")
def meta():
    return {"version": __version__, "rules": [r.__dict__ for r in RULES.values()], "dispositions": DISPOSITIONS,
            "policy": load_policy(), "llm_provider": llm.provider()}


@app.get("/api/repos")
def repos():
    return svc().repos()


@app.post("/api/repos/upload")
async def upload_repo(request: Request, name: str = Query(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")):
    """Upload a repository as a .zip (raw request body, Content-Type: application/zip)."""
    return svc().upload_repo(name, await request.body())


@app.get("/api/patches")
def patches():
    return svc().patches()


@app.get("/api/patches/{name}", response_class=PlainTextResponse)
def patch(name: str, repo: str | None = Query(None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")):
    return svc().patch_text(name, repo)


@app.post("/api/scans/full")
def scan_full(req: FullScanReq):
    return svc().scan_full(req.repo or svc().default_repo())


@app.post("/api/scans/diff")
def scan_diff(req: DiffScanReq):
    return svc().scan_diff(req.repo or svc().default_repo(), patch_name=req.patch_name, patch_text=req.patch_text, base_ref=req.base_ref, head_ref=req.head_ref)


@app.get("/api/scans")
def scans():
    return svc().store.list_scans()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    return svc().get_scan(scan_id)


@app.post("/api/scans/{scan_id}/rescan")
def rescan(scan_id: str):
    return svc().rescan(scan_id)


@app.get("/api/scans/{scan_id}/gate")
def gate(scan_id: str):
    return svc().get_scan(scan_id)["gate"]


@app.get("/api/scans/{scan_id}/workspace-patch", response_class=PlainTextResponse)
def workspace_patch(scan_id: str):
    return svc().workspace_patch(scan_id)


@app.get("/api/scans/{scan_id}/report/{kind}")
def report(scan_id: str, kind: str):
    out = svc().report(scan_id, kind)
    if kind == "sarif":
        return JSONResponse(out, headers={"Content-Disposition": f'attachment; filename="{scan_id}.sarif"'})
    return PlainTextResponse(out, media_type="text/markdown")


@app.get("/api/scans/{scan_id}/findings/{fp}")
def finding(scan_id: str, fp: str):
    return svc().finding(scan_id, fp)[1]


@app.get("/api/scans/{scan_id}/findings/{fp}/explain")
def explain(scan_id: str, fp: str):
    return svc().explain(scan_id, fp)


@app.post("/api/scans/{scan_id}/findings/{fp}/fix")
def propose_fix(scan_id: str, fp: str):
    return svc().propose(scan_id, fp)


@app.post("/api/scans/{scan_id}/findings/{fp}/verify")
def verify_fix(scan_id: str, fp: str):
    return svc().verify(scan_id, fp)


@app.post("/api/scans/{scan_id}/findings/{fp}/apply")
def apply_fix(scan_id: str, fp: str):
    return svc().apply_fix(scan_id, fp)


@app.post("/api/scans/{scan_id}/findings/{fp}/decisions")
def record_decision(scan_id: str, fp: str, req: DecisionReq):
    return svc().record_decision(scan_id, fp, req.disposition, req.reviewer, req.comment, req.evidence, req.scope,
                                 req.valid_until, req.prior_id)


@app.get("/api/decisions")
def decisions():
    return svc().memory.all()


class ApprovalReq(BaseModel):
    approver: str = Field(..., min_length=2, max_length=120)
    verdict: str = Field("approved", pattern=r"^(approved|rejected)$")
    comment: str = Field("", max_length=4000)


@app.post("/api/decisions/{decision_id}/approvals")
def approve_decision(decision_id: int, req: ApprovalReq):
    """Maker != checker: a different person approves or rejects a recorded decision (400 if it is the same person)."""
    return svc().approve_decision(decision_id, req.approver, req.verdict, req.comment)


@app.get("/api/decisions/review-queue")
def review_queue():
    return svc().review_queue()


@app.get("/api/decisions/{decision_id}/history")
def decision_history(decision_id: int):
    h = svc().memory.history(decision_id)
    if not h:
        raise HTTPException(404, "decision not found")
    return h


@app.get("/api/audit")
def audit(limit: int = 200):
    return svc().store.audit_log(min(limit, 1000))


@app.get("/api/audit/verify")
def audit_verify():
    """Recompute the audit hash chain; ok=false names the first tampered entry."""
    return svc().store.verify_audit_chain()


@app.get("/api/pipeline/run")
def run_pipeline(repo: str | None = None, patch: str | None = None, remediate: bool = True):
    """Server-sent events: one event per pipeline stage (real-time developer feedback)."""
    def stream():
        try:
            for ev in pipeline.run(svc(), repo, patch, auto_remediate=remediate):
                yield f"data: {json.dumps(ev, default=str)}\n\n"
        except Exception as exc:  # surface errors to the UI instead of dropping the stream
            yield f"data: {json.dumps({'stage': 'error', 'status': 'failed', 'title': 'Pipeline error', 'detail': str(exc)})}\n\n"
        yield "event: end\ndata: {}\n\n"
    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


if os.path.isdir(FRONTEND_DIST):
    app.mount("/assets", StaticFiles(directory=os.path.join(FRONTEND_DIST, "assets")), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        return FileResponse(os.path.join(FRONTEND_DIST, "index.html"))
