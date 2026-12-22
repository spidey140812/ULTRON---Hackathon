"""Autonomous workflow engine: plan -> (approve) -> execute through registered tools -> validate -> retry -> record."""
import base64
import json
import re
import threading
import time

import ai, codeguard, db, logs, shield, threat
from security import redact

MAX_STEPS = 6
MAX_ATTEMPTS = 3
_lock = threading.Lock()


def _file(args):
    f = db.get("files", args.get("file_id", ""))
    if not f:
        raise ValueError("This step needs an uploaded file")
    return f["name"], base64.b64decode(f["b64"])


def save_report(res: dict, title: str) -> str:
    return db.put("reports", {**res, "title": title})["id"]


def _security(res, title):
    return {**res, "report_id": save_report(res, title)}


def t_url(a, ctx):
    return _security(threat.analyze_url(a["url"]), "ThreatScan URL report")


def t_message(a, ctx):
    return _security(threat.analyze_message(a["text"]), "ThreatScan message report")


def t_code(a, ctx):
    return _security(codeguard.analyze(*_file(a), check_dependencies=a.get("dependencies", True)), "CodeGuard report")


def t_logs(a, ctx):
    name, data = _file(a)
    return _security(logs.analyze(name, data.decode("utf-8", "ignore")), "Sentinel report")


def t_website(a, ctx):
    return _security(shield.audit(a["url"], authorized=True), "Shield report")


def t_summarize(a, ctx):
    material = json.dumps([{k: v for k, v in r.items() if k in ("kind", "scope", "verdict", "summary", "findings")}
                           for r in ctx], default=str)[:30000]
    if a.get("file_id"):
        material += "\nFILE:\n" + _file(a)[1].decode("utf-8", "ignore")[:30000]
    if ai.configured():
        text = ai.generate(f"Objective: {a['objective']}\nUsing only this material, write the result in markdown "
                           f"with # headings. Label interpretations as such.\n{material}")
        return {"text": text, "generated_by": ai.model()}
    lines = ["# Result", f"Objective: {a['objective']}"]
    for r in ctx:
        if "findings" in r:
            lines += [f"# {r['kind']} on {r['scope']}", f"{len(r['findings'])} findings."]
            lines += [f"- [{f['severity']}] {f['title']} ({f['location']})" for f in r["findings"][:25]]
    if a.get("file_id"):
        lines += ["# File excerpt", *_file(a)[1].decode("utf-8", "ignore").splitlines()[:30]]
    if len(lines) == 2:
        raise ValueError("This objective needs AI. Add GEMINI_API_KEY, or give a URL, message, log or code file.")
    return {"text": redact("\n".join(lines)), "generated_by": "template (no AI configured)"}


def t_document(a, ctx):
    texts = [r["text"] for r in ctx if r.get("text")]
    if not texts:
        raise ValueError("There is no content to put in a document")
    res = {"kind": "document", "scope": a["objective"][:200], "text": texts[-1], "findings": [], "tools": [],
           "limitations": "Review before sharing."}
    return {"report_id": save_report(res, a["objective"][:80]), "formats": ["pdf", "docx", "pptx"]}


TOOLS = {
    "analyze_url": {"run": t_url, "needs": ["url"], "desc": "Phishing heuristics for a URL", "approval": False, "out": "findings"},
    "analyze_message": {"run": t_message, "needs": ["text"], "desc": "Check a suspicious message", "approval": False, "out": "findings"},
    "scan_code": {"run": t_code, "needs": ["file_id"], "desc": "Static analysis, secrets, dependencies (names/versions go to OSV)", "approval": True, "out": "findings"},
    "analyze_logs": {"run": t_logs, "needs": ["file_id"], "desc": "Parse and triage security logs", "approval": False, "out": "findings"},
    "audit_website": {"run": t_website, "needs": ["url"], "desc": "Passive website configuration audit (contacts the site)", "approval": True, "out": "findings"},
    "summarize": {"run": t_summarize, "needs": ["objective"], "desc": "Write up results or answer the objective", "approval": False, "out": "text"},
    "make_document": {"run": t_document, "needs": ["objective"], "desc": "Create a PDF/DOCX/PPTX deliverable", "approval": False, "out": "report_id"},
}


def rule_plan(objective: str, file: dict | None) -> tuple[str, list]:
    low = objective.lower()
    url = re.search(r"(?:https?://|www\.)\S+|\b[\w\-]+(?:\.[\w\-]+)*\.(?:com|org|net|io|dev|in|app|xyz|top)\b\S*", objective)
    steps, category = [], "general"
    if file:
        name = file["name"].lower()
        if name.endswith(".log") or re.search(r"\blogs?\b|incident", low):
            category, steps = "log-analysis", [("analyze_logs", {"file_id": file["id"]})]
        elif name.endswith((".zip", ".py", ".js", ".jsx", ".ts", ".json", ".yml", ".yaml", ".env")) or "requirements" in name \
                or re.search(r"code|vulnerab|secret", low):
            category, steps = "code-security", [("scan_code", {"file_id": file["id"]})]
    if not steps and url and re.search(r"audit|header|config|my (web)?site|tls", low):
        category, steps = "website-audit", [("audit_website", {"url": url[0].rstrip(".,")})]
    elif not steps and url:
        category, steps = "threat-analysis", [("analyze_url", {"url": url[0].rstrip(".,")})]
    elif not steps and re.search(r"phish|scam|suspicious (message|email|sms|text)", low):
        category, steps = "threat-analysis", [("analyze_message", {"text": objective})]
    args = {"objective": objective}
    if file and not steps:
        args["file_id"] = file["id"]
    steps.append(("summarize", args))
    if re.search(r"report|document|docx|pdf|presentation|slides|deck", low):
        steps.append(("make_document", {"objective": objective}))
    return category, [{"tool": t, "args": a} for t, a in steps]


def ai_plan(objective: str, file: dict | None) -> tuple[str, list]:
    catalog = {n: {"does": t["desc"], "args": t["needs"]} for n, t in TOOLS.items()}
    raw = ai.generate(
        f"Plan this objective with these tools only: {json.dumps(catalog)}. Uploaded file: "
        f"{json.dumps({'file_id': file['id'], 'name': file['name']}) if file else 'none'}. Reply as JSON "
        f'{{"category": str, "steps": [{{"tool": str, "args": object}}]}}, at most {MAX_STEPS} steps, '
        f"ending with summarize (and make_document if a document is wanted).\nObjective: {objective}", json_mode=True)
    plan = json.loads(raw)
    steps = []
    for s in plan["steps"][:MAX_STEPS]:
        tool, args = s["tool"], dict(s.get("args") or {})
        if tool not in TOOLS:
            raise ValueError("unknown tool in plan")
        if "objective" in TOOLS[tool]["needs"]:
            args["objective"] = objective
        if file and "file_id" in args:
            args["file_id"] = file["id"]
        # A model may not invent targets: URLs must come from the user's own words.
        if "url" in args and args["url"] not in objective:
            raise ValueError("plan targets a URL the user did not give")
        if any(k not in args for k in TOOLS[tool]["needs"]):
            raise ValueError("plan is missing arguments")
        steps.append({"tool": tool, "args": args})
    if any(s["tool"] == "scan_code" for s in steps):  # scanned source is never forwarded to the AI
        for s in steps:
            if s["tool"] == "summarize":
                s["args"].pop("file_id", None)
    if not steps:
        raise ValueError("empty plan")
    return str(plan.get("category", "general")), steps


def create(objective: str, file_id: str | None = None) -> dict:
    file = db.get("files", file_id) if file_id else None
    if file_id and not file:
        raise ValueError("Uploaded file not found")
    planner = "rules"
    if ai.configured():
        try:
            category, steps = ai_plan(objective, file)
            planner = ai.model()
        except (ai.AIError, ValueError, KeyError, TypeError):
            category, steps = rule_plan(objective, file)
            planner = "rules (AI plan unavailable)"
    else:
        category, steps = rule_plan(objective, file)
    for s in steps:
        s.update(status="pending", attempts=0, result=None, error=None, needs_approval=TOOLS[s["tool"]]["approval"])
    status = "awaiting_approval" if any(s["needs_approval"] for s in steps) else "planned"
    return db.put("workflows", {"objective": redact(objective), "category": category, "planner": planner,
                                "steps": steps, "status": status, "history": [[time.time(), "planned"]]})


def _mark(wf, event):
    wf["history"].append([time.time(), event])
    db.put("workflows", wf, wf["id"])


def run(wf_id: str, approved: bool = False) -> dict:
    with _lock:  # claim the workflow so two requests cannot execute it twice
        wf = db.get("workflows", wf_id)
        if not wf:
            raise KeyError("Workflow not found")
        if wf["status"] == "awaiting_approval" and not approved:
            raise PermissionError("This plan contains sensitive steps and needs your approval")
        if wf["status"] not in ("planned", "awaiting_approval", "failed"):
            raise ValueError(f"A {wf['status']} workflow cannot be started")
        if wf["status"] == "failed" and any(s["needs_approval"] and s["status"] != "done" for s in wf["steps"]) and not approved:
            raise PermissionError("Approve again to retry sensitive steps")
        if approved:
            db.audit("workflow.approved", wf_id)
        wf["status"] = "running"
        _mark(wf, "started")
    context = []
    for i, step in enumerate(wf["steps"]):
        if step["status"] == "done":
            context.append(step["result"])
            continue
        tool = TOOLS[step["tool"]]
        step.update(status="running", error=None)
        _mark(wf, f"step {i + 1} running: {step['tool']}")
        for attempt in range(1, MAX_ATTEMPTS + 1):
            step["attempts"] = attempt
            try:
                out = tool["run"](step["args"], context)
                if not isinstance(out, dict) or tool["out"] not in out:
                    raise ValueError("Tool output failed validation")
                step.update(status="done", result=out)
                context.append(out)
                break
            except Exception as e:  # every failure is recorded against the step
                retry = getattr(e, "retryable", False) or isinstance(e, (TimeoutError, ConnectionError))
                known = isinstance(e, (ValueError, PermissionError, ai.AIError))
                step["error"] = redact(str(e)) if known else f"Internal error ({type(e).__name__})"
                if not retry or attempt == MAX_ATTEMPTS:
                    step["status"] = "failed"
                    break
                _mark(wf, f"step {i + 1} retry {attempt}")
                time.sleep(0.5 * attempt)
        _mark(wf, f"step {i + 1} {step['status']}")
        if step["status"] == "failed":
            wf["status"] = "failed"
            _mark(wf, "failed")
            return wf
    wf["status"] = "completed"
    _mark(wf, "completed")
    return wf
