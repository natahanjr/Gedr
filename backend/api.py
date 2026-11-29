"""
FastAPI backend for Gədr.

Endpoints:
  POST /api/scan/upload      - upload one file, scan it
  POST /api/scan/project     - scan an existing local path
  GET  /api/projects         - list projects
  GET  /api/projects/{id}    - project detail with scans
  GET  /api/scans/{scan_id}  - scan result with findings
  POST /api/scans/{scan_id}/ai - run Gədr analysis on findings
  GET  /api/scans/{scan_id}/report - download PDF report
  GET  /api/health           - health + installed tools info

Run:  uvicorn backend.api:app --host 0.0.0.0 --port 8000
"""
import ipaddress
import json
import logging
import os
import re
import secrets as _secrets
import shutil
import socket
import tempfile
import threading
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

from fastapi import (
    BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Request,
    UploadFile, status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordRequestForm
from starlette.background import BackgroundTask

from ai.ai_agent import GedrAgent as _DirectAgent, get_fallback as _ai_fallback
from backend.scanner_manager import ScannerManager, finding_score, severity_breakdown
from backend.path_security import validate_scan_path, PathSecurityError
from backend.upload_validator import validate_upload, UploadValidationError
from database.sqlite_manager import PostgresManager, _lock as _db_lock
from reports.pdf_generator import SecurityReportGenerator
from backend.auth import AuthHandler, get_current_user, get_current_user_optional, oauth2_scheme
from backend.autofix_engine import AutoFixEngine
from backend.rate_limit import check as rate_check

# --- SSRF protection ---------------------------------------------------
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]


def _validate_scan_target(target: str) -> str:
    """Validate external scan target; reject private/reserved IPs.

    Uses urlparse to extract the bare hostname (stripping scheme,
    userinfo and port) so that targets like ``http://127.0.0.1:22``
    or ``http://attacker@127.0.0.1`` cannot bypass the private-IP
    blocklist by causing DNS resolution to fail.
    """
    target = target.strip()
    if not target:
        raise HTTPException(400, "Target is required")
    if len(target) > 253:
        raise HTTPException(400, "Target too long")
    if re.search(r'[;&|`$(){}\n\r]', target):
        raise HTTPException(400, "Target contains invalid characters")

    # Extract the bare hostname, dropping scheme/userinfo/port.
    parsed = urlparse(target if "://" in target else "//" + target)
    host = parsed.hostname
    if not host:
        # Fallback: treat the target as a bare hostname (strip port).
        host = target.split(":")[0].split("/")[0]
    if not host:
        raise HTTPException(400, "Cannot parse target host")

    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except socket.gaierror:
        raise HTTPException(400, f"Cannot resolve host: {host}")

    for net in _BLOCKED_NETWORKS:
        if ip in net:
            raise HTTPException(403, "Scanning private/reserved targets is not allowed")

    return target


# --- Account lockout ---------------------------------------------------
_LOGIN_LOCKOUT_THRESHOLD = 10
_LOGIN_LOCKOUT_WINDOW = 900  # 15 minutes

# Optional file-backed state dir shared with the rate limiter, so
# login-failure tracking is visible across workers/processes.
_LOGIN_STATE_DIR = os.getenv("CCI_LOGIN_STATE_DIR") or os.getenv("CCI_RATE_LIMIT_STATE_DIR")
_LOGIN_STATE_PATH: Path | None = Path(_LOGIN_STATE_DIR) if _LOGIN_STATE_DIR else None

_failed_logins: dict[str, list[float]] = defaultdict(list)
_failed_logins_lock = threading.Lock()


def _login_state_file(username: str) -> Path | None:
    if _LOGIN_STATE_PATH is None:
        return None
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in username)
    return _LOGIN_STATE_PATH / f"login_{safe}.json"


def _load_login_state(username: str) -> list[float]:
    sf = _login_state_file(username)
    if sf is None:
        with _failed_logins_lock:
            return list(_failed_logins[username])
    try:
        return json.loads(sf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []


def _save_login_state(username: str, times: list[float]) -> None:
    sf = _login_state_file(username)
    if sf is None:
        with _failed_logins_lock:
            _failed_logins[username] = times
        return
    try:
        sf.write_text(json.dumps(times), encoding="utf-8")
    except OSError:
        pass
    with _failed_logins_lock:
        _failed_logins[username] = times


def _check_login_lockout(username: str):
    now = time.time()
    times = _load_login_state(username)
    times = [t for t in times if now - t < _LOGIN_LOCKOUT_WINDOW]
    if len(times) >= _LOGIN_LOCKOUT_THRESHOLD:
        _save_login_state(username, times)
        raise HTTPException(429, "Account temporarily locked due to too many failed attempts")
    _save_login_state(username, times)

app = FastAPI(
    title="Gədr API",
    description="AI-enhanced multi-language static security analysis platform",
    version="1.0.0",
)

# Thread pool for offloading blocking scanner + AI work so FastAPI's
# event loop is never starved by a 500-file scan or a slow LLM call.
_worker_pool = ThreadPoolExecutor(
    max_workers=int(os.getenv("CCI_WORKER_THREADS", "4")),
    thread_name_prefix="gedr-worker",
)

_cors_origins = os.getenv("CCI_CORS_ORIGINS", "")
if _cors_origins:
    _allowed_origins = [o.strip() for o in _cors_origins.replace(",", ";").split(";") if o.strip()]
else:
    _allowed_origins = ["http://127.0.0.1:8000", "http://localhost:8000"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    allow_credentials=True,
)

db = PostgresManager()
manager = ScannerManager(db)

# Single canonical AI agent. The optional ai_service/ microservice
# remains available as a *sidecar* via CCI_AI_MICROSERVICE_URL for
# users who want container isolation, but the backend now always
# resolves through this in-process agent — no more "two parallel
# implementations disagree about whether AI is on" state.
# CCI_AI_URL is the legacy alias set by run.py / scripts/start.sh.
_AI_MICROSERVICE = (
    os.getenv("CCI_AI_MICROSERVICE_URL") or os.getenv("CCI_AI_URL") or ""
).rstrip("/")
agent = _DirectAgent()
autofix = AutoFixEngine(agent)
if _AI_MICROSERVICE:
    print(f"[AI] Sidecar microservice configured at {_AI_MICROSERVICE} (will be used as fallback if in-process agent is offline)")
elif agent.available:
    print(f"[AI] In-process agent enabled (model: {agent.model})")
else:
    print("[AI] No API key set - AI analysis will use offline fallback")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.middleware("http")
async def no_cache_static(request: Request, call_next):
    """Always revalidate static assets so frontend edits appear on refresh."""
    response = await call_next(request)
    if request.url.path.startswith("/static") or request.url.path == "/":
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


def _enforce_rate(limit: int, request: Request):
    allowed, info = rate_check(limit, request)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Retry after {info['retry_after']}s.",
            headers={"Retry-After": str(info["retry_after"])},
        )


async def run_in_thread(fn, *args, **kwargs):
    """Run a blocking function on the worker pool so the event loop
    stays responsive. Returns a coroutine that yields the function's
    return value."""
    import asyncio
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_worker_pool, lambda: fn(*args, **kwargs))


# ----------------------------------------------------------------------
# Ownership / authorization helpers
# ----------------------------------------------------------------------
def _owner_filter(user: dict | None) -> str | None:
    """Return the owner id a request is restricted to, or None for all.

    ``None`` is used for admins and for explicitly configured public mode.
    """
    if user is None or user.get("role") == "admin":
        return None
    return user.get("sub") or ""


def _owned_project(user: dict | None, project_id: str) -> dict:
    project = db.get_project(project_id, _owner_filter(user))
    if not project:
        raise HTTPException(404, "Project not found")
    return project


def _owned_scan(user: dict | None, scan_id: str) -> dict:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    _owned_project(user, scan["project_id"])
    return scan


# ----------------------------------------------------------------------
# Authentication Endpoints
# ----------------------------------------------------------------------
@app.post("/api/auth/login")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    _enforce_rate(5, request)
    _check_login_lockout(form_data.username)
    user = db.get_user(form_data.username)
    if not user or not AuthHandler.verify_password(form_data.password, user["hashed_password"]):
        times = _load_login_state(form_data.username)
        times.append(time.time())
        _save_login_state(form_data.username, times)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    # Successful login clears the failure record.
    sf = _login_state_file(form_data.username)
    if sf is not None:
        try:
            sf.unlink(missing_ok=True)
        except OSError:
            pass
    with _failed_logins_lock:
        _failed_logins.pop(form_data.username, None)

    access_token = AuthHandler.create_access_token(data={"sub": user["username"], "role": user["role"]})
    return {"access_token": access_token, "token_type": "bearer", "role": user["role"]}

@app.post("/api/auth/register")
async def register(request: Request, username: str = Form(...), password: str = Form(...)):
    _enforce_rate(3, request)
    if os.getenv("REGISTER_ENABLED", "true").lower() not in ("1", "true", "yes", "on"):
        raise HTTPException(status_code=403, detail="Public registration is disabled")

    # Username validation
    if len(username) < 3 or len(username) > 64:
        raise HTTPException(400, "Username must be 3-64 characters")
    if not re.match(r'^[a-zA-Z0-9_-]+$', username):
        raise HTTPException(400, "Username must be alphanumeric (underscores and hyphens allowed)")

    # Password validation
    if len(password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters")
    if len(password.encode("utf-8")) > 72:
        raise HTTPException(400, "Password must be at most 72 bytes")
    if password.lower() == username.lower():
        raise HTTPException(400, "Password cannot be the same as username")

    if db.get_user(username):
        raise HTTPException(status_code=400, detail="Username already registered")

    hashed_pw = AuthHandler.get_password_hash(password)
    user_id = db.create_user(username, hashed_pw, "user")
    return {"msg": f"User {username} created successfully", "user_id": user_id}


@app.post("/api/auth/logout")
async def logout(current_user: dict = Depends(get_current_user), token: str = Depends(oauth2_scheme)):
    """Revoke the current JWT token."""
    AuthHandler.revoke_token(token)
    return {"msg": "Logged out"}


@app.get("/")
def index():
    """Serve the SPA dashboard."""
    return FileResponse(str(FRONTEND_DIR / "index.html"))


# ----------------------------------------------------------------------
@app.get("/api/health")
def health():
    try:
        db_ok = bool(db.list_projects()) or True
    except Exception:
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "ai_enabled": agent.available,
        "tools": {
            "bandit": bool(shutil.which("bandit")),
            "semgrep": bool(shutil.which("semgrep")),
            "spotbugs": bool(shutil.which("spotbugs")),
            "pmd": bool(shutil.which("pmd")),
            "clang": bool(shutil.which("clang")),
        },
    }


@app.get("/api/connectors")
def list_connectors():
    """List all external scanner connectors with availability status."""
    return manager.list_connectors()


@app.post("/api/scan/external")
async def scan_external(
    connector: str = Form(...),
    target: str = Form(...),
    current_user: dict = Depends(get_current_user),
):
    """Run an external scanner (openvas/nmap/nessus/custom) against a target.

    Returns normalized findings in the standard CCI format.
    """
    target = _validate_scan_target(target)

    def _do():
        result = manager.run_connector(connector, target.strip())
        if not result.success:
            raise RuntimeError(f"{connector} scan failed: {result.error}")
        project_id = db.create_project(
            f"External: {connector}", connector, target, current_user["sub"]
        )
        scan_id = db.create_scan(project_id)
        findings = result.findings
        finding_ids = db.insert_findings(scan_id, findings)
        score = manager.risk.compute_security_score(findings, 1)
        summary = f"External scan via {connector}. {len(findings)} findings."
        db.finish_scan(scan_id, 1, score, False, summary)
        return {
            "scan_id": scan_id,
            "project_id": project_id,
            "score": score,
            "grade": manager.risk.grade(score),
            "files_scanned": 1,
            "findings": findings,
            "summary": summary,
            "ai_enabled": False,
        }

    try:
        return await run_in_thread(_do)
    except RuntimeError as e:
        raise HTTPException(502, str(e))


@app.post("/api/scan/upload")
async def scan_upload(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    use_ai: bool = Form(False),
    user: dict | None = Depends(get_current_user_optional),
):
    """Scan a single uploaded source file.

    Security: Validates filename, file size, MIME type, and magic bytes
    to prevent DoS, zip bombs, and binary execution attacks.
    Rate-limited to 10 scans per minute per client.

    The synchronous scan runs on a worker thread so the event loop
    stays responsive. AI enrichment (slow, per-finding LLM calls) is
    queued as a background task after the scan completes.
    """
    _enforce_rate(10, request)
    try:
        file_data = await file.read()
        validate_upload(file.filename, file_data)

        safe_name = Path(file.filename).name
        tmp = Path(tempfile.mkdtemp(prefix="cci_upload_"))
        dest = tmp / safe_name
        dest.write_bytes(file_data)

        def _do_scan():
            try:
                return manager.scan_path(
                    dest, use_ai=False, owner_id=(user or {}).get("sub", "")
                )
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

        result = await run_in_thread(_do_scan)

        if use_ai and result.get("scan_id"):
            background.add_task(_run_ai_enrichment, result["scan_id"])
            background.add_task(_run_ai_summary, result["scan_id"])

        return _scan_response(result)
    
    except UploadValidationError as e:
        raise HTTPException(400, f"Upload validation failed: {str(e)}")
    except Exception as e:
        raise HTTPException(500, f"Upload processing failed: {str(e)}")


@app.post("/api/scan/project")
async def scan_project(
    request: Request,
    background: BackgroundTasks,
    path: str = Form(...),
    use_ai: bool = Form(False),
    user: dict | None = Depends(get_current_user_optional),
):
    """Scan a directory on the local filesystem.

    Security: Validates path to prevent traversal attacks, symlink
    following, and scanning system-critical directories. Absolute
    paths are only allowed when they fall under CCI_ALLOWED_SCAN_ROOTS.
    """
    try:
        allowed_roots = os.getenv("CCI_ALLOWED_SCAN_ROOTS", "")
        p = validate_scan_path(path, allow_absolute=True, allowed_roots=allowed_roots)
    except PathSecurityError as e:
        raise HTTPException(400, f"Invalid scan path: {str(e)}")

    # Heavy filesystem walk + tool execution happens off the event loop.
    result = await run_in_thread(
        manager.scan_path, p, use_ai=False, owner_id=(user or {}).get("sub", "")
    )

    if use_ai and result.get("scan_id"):
        background.add_task(_run_ai_enrichment, result["scan_id"])
        background.add_task(_run_ai_summary, result["scan_id"])

    return _scan_response(result)


def _scan_response(result: dict) -> dict:
    return {
        "scan_id": result["scan_id"],
        "project_id": result["project_id"],
        "security_score": result["score"],
        "grade": result["grade"],
        "files_scanned": result["files_scanned"],
        "findings_count": len(result["findings"]),
        "summary": result["summary"],
        "ai_enabled": result["ai_enabled"],
        "findings": result["findings"],
    }


def _run_ai_enrichment(scan_id: str) -> None:
    """Best-effort post-scan AI enrichment.

    Runs in a worker thread so the HTTP request that triggered the
    scan does not block on slow LLM calls (each finding has a
    deliberate 0.5s sleep between calls; 50 findings = 25s).
    Failures are logged — the scan itself is already complete.
    """
    try:
        findings = db.get_findings(scan_id)
        if findings and agent and agent.available:
            agent.analyze_many(findings, db, max_items=50)
    except Exception as e:
        logger.warning("AI enrichment failed for scan %s: %s", scan_id, e)


def _run_ai_summary(scan_id: str) -> None:
    """Best-effort AI executive summary, persisted in scan summary."""
    try:
        scan = db.get_scan(scan_id)
        if not scan or not agent or not agent.available:
            return
        findings = db.get_findings(scan_id)
        if not findings:
            return
        bd = severity_breakdown(findings)
        top = sorted(findings, key=finding_score, reverse=True)[:8]
        finding_lines = "\n".join(
            f"- [{f.get('severity')}] {f.get('title')} ({f.get('cwe', '-')}) "
            f"in {f.get('file')}:{f.get('line')}"
            for f in top
        ) or "- No findings"
        score = scan.get("security_score", 0)
        grade = manager.risk.grade(score)
        prompt = (
            "You are a senior application security engineer. Write a concise "
            "executive summary (3-5 sentences) for this security assessment.\n\n"
            f"Score: {score}/100 (Grade {grade})\n"
            f"Findings: {len(findings)} "
            f"(C:{bd['Critical']} H:{bd['High']} M:{bd['Medium']} L:{bd['Low']})\n\n"
            f"Top findings:\n{finding_lines}"
        )
        summary = agent.generate(prompt).strip()
        with _db_lock:
            conn = db._connect()
            try:
                conn.execute(
                    "UPDATE scans SET ai_summary=? WHERE id=?",
                    (summary, scan_id),
                )
                conn.commit()
            finally:
                conn.close()
    except Exception as e:
        logger.warning("AI summary update failed for scan %s: %s", scan_id, e)


# ----------------------------------------------------------------------
@app.get("/api/projects")
def list_projects(user: dict | None = Depends(get_current_user_optional)):
    projects = db.list_projects(_owner_filter(user))
    out = []
    for pr in projects:
        scans = db.list_scans(pr["id"])
        latest = scans[0] if scans else None
        out.append({**pr, "last_score": latest.get("security_score") if latest else None,
                    "last_scan": latest.get("started_at") if latest else None})
    return out


@app.get("/api/projects/{project_id}")
def get_project(project_id: str, user: dict | None = Depends(get_current_user_optional)):
    project = _owned_project(user, project_id)
    return {**project, "scans": db.list_scans(project_id)}


# ----------------------------------------------------------------------
@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, user: dict | None = Depends(get_current_user_optional)):
    scan = _owned_scan(user, scan_id)
    findings = db.get_findings(scan_id)
    enriched = []
    for f in findings:
        rec = db.get_recommendation(f["id"])
        enriched.append({**f, "ai_recommendation": rec})
    return {
        "scan": scan,
        "severity_breakdown": db.severity_breakdown(scan_id),
        "findings": enriched,
    }


@app.post("/api/scans/{scan_id}/ai")
async def run_ai_analysis(scan_id: str, user: dict | None = Depends(get_current_user_optional)):
    """Run AI analysis over all findings of a scan via microservice.

    The HTTP call to the AI microservice and the synchronous fallback
    to the local agent run on a worker thread so the event loop is
    not blocked for the duration of the LLM calls.
    """
    scan = _owned_scan(user, scan_id)

    findings = db.get_findings(scan_id)
    if not findings:
        return {"analyzed": 0, "total": 0, "overall_summary": "No findings to analyze."}

    def _do_ai():
        # Optional sidecar: try the AI microservice first if configured.
        # If it fails, fall back to the in-process agent. Single source
        # of truth for "AI is enabled" is agent.available.
        if _AI_MICROSERVICE:
            try:
                payload = {
                    "findings": findings,
                    "scan_summary": scan.get("summary", ""),
                }
                resp = requests.post(
                    f"{_AI_MICROSERVICE}/ai/analyze-many",
                    json=payload,
                    timeout=120,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    for item in data.get("results", []):
                        fid = item.get("finding_id")
                        rec = item.get("analysis", {})
                        # Keep offline/rule-based analyses too: dropping them
                        # here silently loses all recommendations in the
                        # default Docker setup when no API key is configured.
                        if fid and rec and rec.get("explanation"):
                            try:
                                db.save_ai_recommendation(
                                    fid, {**rec, "model": rec.get("model", "ai-service")}
                                )
                            except Exception as e:
                                logger.warning("Failed to save AI recommendation for finding %s: %s", fid, e)
                    return {
                        "analyzed": data.get("analyzed", 0),
                        "total": len(findings),
                        "overall_summary": data.get("overall_summary", ""),
                    }
            except Exception as e:
                print(f"[AI] Microservice call failed: {e}; falling back to in-process agent")

        if agent:
            processed = agent.analyze_many(findings, db, max_items=50)
            mode = "live AI" if agent.available else "offline rule-based fallback"
            return {
                "analyzed": processed,
                "total": len(findings),
                "overall_summary": f"Analyzed via {mode}.",
            }
        raise RuntimeError("AI service not available")

    try:
        return await run_in_thread(_do_ai)
    except RuntimeError:
        raise HTTPException(503, "AI service not available. Set CCI_AI_API_KEY in .env.")


@app.post("/api/scans/{scan_id}/summary")
async def scan_summary(scan_id: str, user: dict | None = Depends(get_current_user_optional)):
    """Generate an AI executive summary for a scan.

    Runs on a worker thread so the event loop is not blocked while the
    LLM completes a potentially long summary generation.
    """
    scan = _owned_scan(user, scan_id)
    findings = db.get_findings(scan_id)
    score = scan.get("security_score", 0)
    grade = manager.risk.grade(score)

    def _do_summary():
        # Optional sidecar microservice first, then in-process agent.
        if _AI_MICROSERVICE:
            try:
                payload = {
                    "scan_summary": scan.get("summary", ""),
                    "findings": findings,
                    "grade": grade,
                    "score": score,
                }
                resp = requests.post(
                    f"{_AI_MICROSERVICE}/ai/summarize",
                    json=payload,
                    timeout=60,
                )
                if resp.status_code == 200:
                    return resp.json()
            except Exception as e:
                print(f"[AI] Microservice summarize failed: {e}; falling back to in-process agent")

        # 2) Fallback: direct agent (works offline or with configured API key)
        if agent and agent.available:
            bd = severity_breakdown(findings)
            top = sorted(findings, key=finding_score, reverse=True)[:8]
            finding_lines = "\n".join(
                f"- [{f.get('severity')}] {f.get('title')} ({f.get('cwe', '-')}) in {f.get('file')}:{f.get('line')}"
                for f in top
            ) or "- No findings"
            prompt = (
                "You are a senior application security engineer. Write a concise executive summary "
                "(3-5 sentences) for this security assessment. Cover the overall risk posture, the most "
                "critical issues, and the top recommended next steps.\n\n"
                f"Security Score: {score}/100 (Grade {grade})\n"
                f"Total Findings: {len(findings)} "
                f"(Critical: {bd['Critical']}, High: {bd['High']}, Medium: {bd['Medium']}, Low: {bd['Low']})\n\n"
                f"Top findings:\n{finding_lines}\n\n"
                "Respond with plain text only - no markdown."
            )
            try:
                text = agent.generate(prompt)
                return {"summary": text.strip(), "model": agent.model}
            except Exception as e:
                raise RuntimeError(f"AI summary failed: {e}")
        # No AI configured: build a deterministic summary from the data
        # so users still get an executive overview (never a silent 503).
        bd = severity_breakdown(findings)
        top = sorted(findings, key=finding_score, reverse=True)[:3]
        top_lines = "; ".join(
            f"{f.get('title')} ({f.get('file')}:{f.get('line')})" for f in top
        ) or "none"
        summary = (
            f"This assessment covered {len(findings)} findings "
            f"(Critical: {bd['Critical']}, High: {bd['High']}, Medium: {bd['Medium']}, Low: {bd['Low']}) "
            f"for a computed security score of {score}/100 (grade {grade}). "
            f"Highest-priority issues: {top_lines}. "
            "Set CCI_AI_API_KEY to enable Gədr AI-generated reasoning and remediation guidance."
        )
        return {"summary": summary, "model": "deterministic (no AI key configured)"}

    try:
        return await run_in_thread(_do_summary)
    except RuntimeError as e:
        msg = str(e)
        status_code = 503 if "not available" in msg else 502
        raise HTTPException(status_code, msg)


@app.post("/api/scans/{scan_id}/autofix")
async def run_autofix(
    scan_id: str,
    dry_run: bool = Form(False),
    current_user: dict = Depends(get_current_user),
):
    """Preview or apply AI fixes and create a security branch."""
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can apply auto-fixes")

    scan = _owned_scan(current_user, scan_id)

    findings = db.get_findings(scan_id)
    fixes = []
    for f in findings:
        rec = db.get_recommendation(f["id"])
        if rec and rec.get("secure_code"):
            fixes.append({
                "file": f["file"],
                "old_code": f["code"],
                "new_code": rec["secure_code"],
                "line": f.get("line", 0),
            })

    if not fixes:
        return {"msg": "No auto-fixable vulnerabilities found.", "dry_run": dry_run}

    project = db.get_project(scan["project_id"])
    if not project:
        raise HTTPException(500, "Project data missing for this scan")

    source = Path(project.get("source_path", ""))

    def _do_autofix():
        return autofix.create_security_pr(source, scan_id, fixes, dry_run=dry_run)

    success, result = await run_in_thread(_do_autofix)
    if success:
        return {"msg": result, "dry_run": dry_run}
    raise HTTPException(500, f"Auto-fix failed: {result}")

@app.get("/api/scans/{scan_id}/report")
async def download_report(scan_id: str, user: dict | None = Depends(get_current_user_optional)):
    scan = _owned_scan(user, scan_id)
    project = db.get_project(scan["project_id"])
    findings = db.get_findings(scan_id)
    recs = {}
    for f in findings:
        rec = db.get_recommendation(f["id"])
        if rec:
            recs[f["id"]] = rec

    def _render():
        # Write to a unique temp file per request so concurrent downloads
        # never collide on the same output path.
        fd, tmp_path = tempfile.mkstemp(prefix="cci_report_", suffix=".pdf")
        os.close(fd)
        out = SecurityReportGenerator().generate(
            project, scan, findings, recs, output_path=Path(tmp_path)
        )
        return out

    # Heavy CPU work (PDF rendering) runs off the event loop.
    out = await run_in_thread(_render)
    return FileResponse(
        out,
        media_type="application/pdf",
        filename=out.name,
        background=BackgroundTask(os.unlink, str(out)),
    )


@app.delete("/api/projects/{project_id}")
async def delete_project(project_id: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can delete projects")
    if not db.get_project(project_id):
        raise HTTPException(404, "Project not found")
    db.delete_project(project_id)
    return {"deleted": project_id}


@app.delete("/api/history")
async def clear_history(current_user: dict = Depends(get_current_user)):
    """Delete all projects, scans, findings and AI recommendations."""
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admins can clear history")
    db.clear_history()
    return {"deleted": True}
