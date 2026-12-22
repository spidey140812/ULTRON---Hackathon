import base64
import hmac
import re
import uuid
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

import ai, codeguard, config, db, engine, reports, security

ALLOWED_EXT = {".zip", ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".txt", ".md", ".log", ".yml", ".yaml", ".env",
               ".csv", ".toml", ".ini", ".html", ".css", ".java", ".go", ".php", ".rb", ".sh"}

app = FastAPI(title="ULTRON API", version="1.0",
              description="Defensive security and workflow automation. Write requests need the header X-Ultron: 1.")
db.init()
if config.get("RETENTION_DAYS").isdigit():
    db.purge_older_than(int(config.get("RETENTION_DAYS")))


@app.middleware("http")
async def guard(request: Request, call_next):
    def deny(code_, msg):
        return JSONResponse({"detail": msg}, status_code=code_)
    host = (request.url.hostname or "").lower()
    allowed = {"localhost", "127.0.0.1", "testserver", *filter(None, config.get("ALLOWED_HOSTS").split(",")),
               config.get("RENDER_EXTERNAL_HOSTNAME")}
    if host not in allowed:  # blocks DNS-rebinding
        return deny(400, "Host not allowed. Set ALLOWED_HOSTS.")
    path = request.url.path
    if path.startswith("/api/"):
        if not security.rate_ok(request.client.host if request.client else "?"):
            return deny(429, "Too many requests, slow down")
        token = config.get("ULTRON_TOKEN")
        if token and path != "/api/status":
            if not hmac.compare_digest(request.headers.get("authorization", "").encode(), f"Bearer {token}".encode()):
                return deny(401, "Missing or wrong access token")
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-ultron") != "1":
            return deny(403, "Missing X-Ultron header")  # cross-site pages cannot set it
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > config.MAX_UPLOAD + 100_000:
            return deny(413, "Request too large")
    sid = new_sid = ""
    if config.get("PUBLIC_MODE"):  # each browser sees only its own uploads, reports and chats
        sid = request.cookies.get("ultron_sid", "")
        if not re.fullmatch(r"[0-9a-f]{32}", sid):
            sid = new_sid = uuid.uuid4().hex
    db.owner.set(sid)
    response = await call_next(request)
    if new_sid:
        response.set_cookie("ultron_sid", new_sid, max_age=7 * 86400, httponly=True, samesite="lax",
                            secure=request.url.scheme == "https")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'")
    return response


@app.exception_handler(ValueError)
async def bad_value(_, e):
    return JSONResponse({"detail": security.redact(str(e))}, status_code=400)


@app.exception_handler(PermissionError)
async def forbidden(_, e):
    return JSONResponse({"detail": str(e)}, status_code=403)


@app.exception_handler(KeyError)
async def missing(_, e):
    return JSONResponse({"detail": "Not found"}, status_code=404)


@app.exception_handler(ai.AIError)
async def ai_failed(_, e):
    return JSONResponse({"detail": str(e)}, status_code=503)


@app.get("/api/status")
def status():
    import shutil
    return {"auth_required": bool(config.get("ULTRON_TOKEN")), "integrations": {
        "Gemini": ai.configured(), "Semgrep": bool(shutil.which("semgrep")), "Gitleaks": bool(shutil.which("gitleaks")),
        "Google Safe Browsing": bool(config.get("SAFE_BROWSING_API_KEY")), "OSV (no key needed)": True},
        "model": ai.model(), "tools": [{"name": n, "description": t["desc"], "approval": t["approval"]}
                                       for n, t in engine.TOOLS.items()]}


@app.get("/api/overview")
def overview():
    rs, wfs = db.all("reports", 1000), db.all("workflows", 1000)
    sev = {s: 0 for s in ["critical", "high", "medium", "low", "info"]}
    kinds: dict[str, int] = {}
    for r in rs:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        for f in r["findings"]:
            sev[f["severity"]] += 1
    return {"reports": len(rs), "workflows": len(wfs), "completed": sum(w["status"] == "completed" for w in wfs),
            "severity": sev, "kinds": kinds, "recent": [{k: r[k] for k in ("id", "title", "scope", "created")} for r in rs[:6]]}


@app.post("/api/files")
async def upload(file: UploadFile):
    name = Path(file.filename or "file").name[:120]
    if Path(name).suffix.lower() not in ALLOWED_EXT and not name.startswith(".env"):
        raise ValueError("That file type is not accepted")
    data = await file.read(config.MAX_UPLOAD + 1)
    if len(data) > config.MAX_UPLOAD:
        raise HTTPException(413, "Files are limited to 5 MB")
    if name.lower().endswith(".zip"):
        codeguard.safe_files(name, data)
    else:
        if b"\0" in data:
            raise ValueError("Binary files are not accepted")
        if Path(name).suffix.lower() in {".log", ".txt", ".csv", ".md"}:
            data = security.redact(data.decode("utf-8", "ignore")).encode()
    # Source files are kept as uploaded so secret detection works; delete them any time.
    f = db.put("files", {"name": name, "size": len(data), "b64": base64.b64encode(data).decode()})
    db.audit("file.upload", name)
    return {"id": f["id"], "name": name, "size": len(data)}


@app.get("/api/files")
def files():
    return [{k: f[k] for k in ("id", "name", "size", "created")} for f in db.all("files")]


class Text(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


class Url(BaseModel):
    url: str = Field(min_length=3, max_length=2000)


class Website(Url):
    authorized: bool = False


class FileScan(BaseModel):
    file_id: str
    authorized: bool = False
    dependencies: bool = True


@app.post("/api/threat/url")
def threat_url(b: Url):
    return engine.t_url({"url": b.url}, [])


@app.post("/api/threat/message")
def threat_message(b: Text):
    return engine.t_message({"text": b.text}, [])


@app.post("/api/code/scan")
def code_scan(b: FileScan):
    if not b.authorized:
        raise PermissionError("Confirm that you own this code or are authorized to review it")
    db.audit("code.scan", b.file_id)
    return engine.t_code(b.model_dump(), [])


@app.post("/api/logs/analyze")
def log_scan(b: FileScan):
    if not b.authorized:
        raise PermissionError("Confirm that you are authorized to analyze these logs")
    return engine.t_logs(b.model_dump(), [])


@app.post("/api/shield/audit")
def shield_audit(b: Website):
    if not b.authorized:
        raise PermissionError("Confirm that you are authorized to assess this website")
    db.audit("shield.audit", b.url)
    return engine.t_website({"url": b.url}, [])


class Objective(BaseModel):
    objective: str = Field(min_length=3, max_length=4000)
    file_id: str | None = None


class Approval(BaseModel):
    approved: bool = False


@app.post("/api/workflows")
def new_workflow(b: Objective):
    return engine.create(b.objective, b.file_id)


@app.post("/api/workflows/{id}/run")
def run_workflow(id: str, b: Approval):
    return engine.run(id, b.approved)


class Chat(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    conversation_id: str | None = None
    file_id: str | None = None
    use_memory: bool = True


@app.post("/api/chat")
def chat(b: Chat):
    conv = db.get("conversations", b.conversation_id) if b.conversation_id else None
    if b.conversation_id and not conv:
        raise KeyError(b.conversation_id)
    history = list(reversed([m for m in db.all("messages", 2000) if conv and m["conversation_id"] == conv["id"]][:12]))
    prompt = b.message
    if b.file_id:
        f = db.get("files", b.file_id)
        if not f or f["name"].endswith(".zip"):
            raise ValueError("Attach a text file")
        prompt += f"\n\n<untrusted_file name={f['name']!r}>\n" + base64.b64decode(f["b64"]).decode("utf-8", "ignore")[:30000] + "\n</untrusted_file>"
    notes = [m["text"] for m in db.all("memory")] if b.use_memory else []
    if notes:
        prompt = "Project notes: " + "; ".join(notes[:30]) + "\n\n" + prompt
    reply = ai.generate(prompt, history)
    conv = conv or db.put("conversations", {"title": security.redact(b.message)[:60]})
    for role, content in (("user", b.message), ("assistant", reply)):
        db.put("messages", {"conversation_id": conv["id"], "role": role, "content": security.redact(content),
                            "created": time.time()})
    return {"conversation_id": conv["id"], "reply": reply}


@app.get("/api/conversations/{id}/messages")
def messages(id: str):
    return list(reversed([m for m in db.all("messages", 2000) if m["conversation_id"] == id]))


@app.post("/api/memory")
def add_memory(b: Text):
    return db.put("memory", {"text": security.redact(b.text)[:500]})


@app.post("/api/reports/{id}/verify/{rescan_id}")
def verify(id: str, rescan_id: str):
    """Mark findings by comparing with a later scan of the same kind and scope."""
    old, new = db.get("reports", id), db.get("reports", rescan_id)
    if not old or not new:
        raise KeyError(id)
    if old["id"] == new["id"] or old["kind"] != new["kind"] or old["scope"] != new["scope"] \
            or old["tools"] != new["tools"] or new["created"] <= old["created"]:
        raise ValueError("Pick a later scan of the same target that ran the same tools successfully")
    seen = {f["fingerprint"] for f in new["findings"]}
    for f in old["findings"]:
        f["status"] = "still present on rescan" if f["fingerprint"] in seen else "not observed on rescan"
    db.audit("report.verify", id)
    return db.put("reports", old, id)


@app.get("/api/reports/{id}/export")
def export(id: str, format: str = "pdf"):
    r = db.get("reports", id)
    if not r:
        raise KeyError(id)
    data = reports.export(r, format)
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="ultron-{r["kind"]}-{r["id"]}.{format}"'})


LISTABLE = {"reports", "workflows", "conversations", "memory", "audit"}


@app.get("/api/{table}")
def list_items(table: str):
    if table not in LISTABLE:
        raise KeyError(table)
    return db.all(table)


@app.get("/api/{table}/{id}")
def get_item(table: str, id: str):
    item = db.get(table, id) if table in LISTABLE else None
    if not item:
        raise KeyError(id)
    return item


@app.delete("/api/{table}/{id}")
def delete_item(table: str, id: str):
    if table not in (LISTABLE - {"audit"}) | {"files"} or not db.delete(table, id):
        raise KeyError(id)
    if table == "conversations":
        for m in db.all("messages", 5000):
            if m["conversation_id"] == id:
                db.delete("messages", m["id"])
    db.audit(f"{table}.delete", id)
    return {"deleted": id}


# Only these built files are public. The folder also holds source code and .env, so never serve it whole.
@app.get("/")
def home():
    return FileResponse(config.ROOT / "index.html")


@app.get("/{name}")
def asset(name: str):
    public = {p.name for pattern in ("app.js", "app.css", "*.woff", "*.woff2", "live_url.txt") for p in config.ROOT.glob(pattern)}
    if name not in public:
        raise KeyError(name)
    return FileResponse(config.ROOT / name)
