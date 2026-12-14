"""CyberTrace's Starlette application. Run from the repository root with Uvicorn."""

from collections import OrderedDict
from dataclasses import dataclass, field
import csv
import logging
from pathlib import Path
from secrets import token_urlsafe
from threading import Lock
from time import monotonic
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse, HTMLResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from web.actions import update_session
from web.analysis import page_context

WEB = Path(__file__).resolve().parent / "web"
TEMPLATES = Environment(loader=FileSystemLoader(WEB), autoescape=True, trim_blocks=True, lstrip_blocks=True)
logger = logging.getLogger(__name__)
MAX_UPLOAD = 25 * 1024 * 1024
COOKIE = "cybertrace_workspace"


@dataclass
class WorkspaceSession:
    state: dict = field(default_factory=dict)
    downloads: dict = field(default_factory=dict)
    lock: Lock = field(default_factory=Lock)
    touched: float = field(default_factory=monotonic)


sessions = OrderedDict()
sessions_lock = Lock()


def get_session(request, create=True):
    identifier = request.cookies.get(COOKIE)
    with sessions_lock:
        now = monotonic()
        while sessions and next(iter(sessions.values())).touched < now - 3600:
            sessions.popitem(last=False)
        session = sessions.get(identifier)
        if session is None:
            if not create:
                raise HTTPException(404)
            identifier = token_urlsafe(32)
            session = WorkspaceSession()
            sessions[identifier] = session
            if len(sessions) > 128:
                sessions.popitem(last=False)
        session.touched = now
        sessions.move_to_end(identifier)
        return identifier, session


def render(session, query):
    with session.lock:
        def download_url(payload, name, mime):
            for key, artifact in session.downloads.items():
                if artifact == (payload, name, mime):
                    return "/download/" + key
            key = token_urlsafe(18)
            if len(session.downloads) >= 4:
                session.downloads.pop(next(iter(session.downloads)))
            session.downloads[key] = (payload, name, mime)
            return "/download/" + key

        context = page_context(session.state, query, download_url)
        if context["view"] == "data":
            context["pending"] = session.state.get("pending")
        return TEMPLATES.get_template("index.html").render(**context)


def workspace_response(request, identifier, result):
    result.headers["Cache-Control"] = "no-store"
    result.headers["X-Content-Type-Options"] = "nosniff"
    result.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; worker-src 'self' blob:; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    result.set_cookie(COOKIE, identifier, httponly=True, samesite="strict", secure=request.url.scheme == "https")
    return result


async def page(request):
    identifier, session = get_session(request)
    try:
        result = HTMLResponse(await run_in_threadpool(render, session, request.query_params))
    except Exception:
        logger.exception("Workspace rendering failed")
        result = HTMLResponse('<p>This view could not load. <a href="/">Return to overview</a></p>', status_code=500)
    return workspace_response(request, identifier, result)


def apply_action(session, form, upload):
    with session.lock:
        return update_session(session, form, upload)


async def update(request):
    if request.headers.get("x-cybertrace-action") != "1":
        raise HTTPException(403)
    length = request.headers.get("content-length", "")
    if not length.isdecimal():
        raise HTTPException(411)
    if int(length) > MAX_UPLOAD + 64 * 1024:
        raise HTTPException(413, "The uploaded CSV is larger than the 25 MB limit.")
    identifier, session = get_session(request)
    upload = None
    async with request.form(max_files=1, max_fields=2048, max_part_size=16 * 1024) as form:
        action = form.get("action")
        if action == "upload":
            file = form.get("file")
            if not isinstance(file, UploadFile) or not (file.filename or "").lower().endswith(".csv"):
                raise HTTPException(400, "Choose a CSV file.")
            name = file.filename.replace(chr(92), "/").rsplit("/", 1)[-1]
            content = await file.read(MAX_UPLOAD + 1)
            if not content or len(content) > MAX_UPLOAD:
                raise HTTPException(400, "Choose a non-empty CSV up to 25 MB.")
            upload = (name, content)
        try:
            target = await run_in_threadpool(apply_action, session, form, upload)
        except (ValueError, TypeError, csv.Error, RuntimeError, OverflowError):
            message = ("Check the CSV format, timestamp values and column assignments. Use a UTF-8 file."
                       if action in ("upload", "mapping") else "Refresh the page and try again.")
            raise HTTPException(400, message) from None
        except Exception:
            logger.exception("Workspace update failed")
            raise HTTPException(500, "Could not complete this request. Try again.") from None
    return workspace_response(request, identifier, JSONResponse({"url": "/?view=" + target}))


def download(request):
    _, session = get_session(request, create=False)
    with session.lock:
        artifact = session.downloads.get(request.path_params["index"])
    if artifact is None:
        raise HTTPException(404)
    content, name, mime = artifact
    return Response(content, media_type=mime, headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(name, safe='')}",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


app = Starlette(routes=[
    Route("/", page),
    Route("/workspace", update, methods=["POST"]),
    Route("/download/{index}", download),
    Mount("/static", StaticFiles(directory=WEB / "static")),
])
