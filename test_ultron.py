import io
import zipfile

import httpx
import pytest

import ai, codeguard, engine, logs, security, shield, threat

FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def upload(client, name, data):
    r = client.post("/api/files", files={"file": (name, data)})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_url_impersonation_detected():
    r = threat.analyze_url("http://paypa1-secure.verify-login.top/account")
    assert any("impersonation" in f["title"] for f in r["findings"]) and r["score"] >= 40


def test_clean_url_is_never_called_safe():
    r = threat.analyze_url("https://example.com")
    assert "not proof of safety" in r["verdict"] and "does NOT mean" in r["limitations"]


def test_rejects_non_web_scheme():
    with pytest.raises(ValueError):
        threat.analyze_url("javascript://alert(1)")


def test_message_cues():
    r = threat.analyze_message("URGENT: your account is locked. Send the OTP at http://bit.ly/x")
    assert {"Urgency or threat", "Asks for credentials or codes", "URL shortener"} <= {f["title"] for f in r["findings"]}


def test_redaction():
    text = f'key={FAKE_KEY} password = "hunter2hunter2" postgres://u:pa55word@db/x'
    out = security.redact(text)
    assert FAKE_KEY not in out and "hunter2" not in out and "pa55word" not in out


def test_code_scan_finds_issues_without_leaking_secret():
    src = f'import subprocess\nAWS="{FAKE_KEY}"\nsubprocess.run(cmd, shell=True)\n'.encode()
    r = codeguard.analyze("app.py", src, check_dependencies=False)
    titles = {f["title"] for f in r["findings"]}
    assert "Exposed secret: AWS access key ID" in titles and "python-shell-true" in titles
    assert FAKE_KEY not in str(r)


def test_zip_slip_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../evil.py", "x=1")
    with pytest.raises(ValueError):
        codeguard.safe_files("a.zip", buf.getvalue())


def test_osv_failure_is_reported_not_hidden(monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("x")
    monkeypatch.setattr(httpx, "post", boom)
    status, fs = codeguard.osv([("PyPI", "flask", "0.1", "requirements.txt")])
    assert "NOT checked" in status and not fs


def test_osv_results(monkeypatch):
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(
        200, json={"results": [{"vulns": [{"id": "GHSA-test"}]}]}, request=httpx.Request("POST", "https://x")))
    _, fs = codeguard.osv([("PyPI", "flask", "0.1", "requirements.txt")])
    assert "GHSA-test" in fs[0]["evidence"]


def test_log_parsing():
    lines = [f"Dec 22 10:00:0{i} h sshd[1]: Failed password for root from 203.0.113.9 port 5" for i in range(6)]
    lines.append("Dec 22 10:00:09 h sshd[1]: Accepted password for root from 203.0.113.9 port 5")
    r = logs.analyze("a.log", "\n".join(lines))
    assert r["findings"][0]["severity"] == "critical" and r["event_counts"]["auth_fail"] == 6


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://localhost", "http://169.254.169.254", "http://10.0.0.1",
                                 "http://[::1]"])
def test_shield_blocks_internal_targets(url):
    with pytest.raises(ValueError):
        shield.audit(url, authorized=True)


def test_shield_needs_authorization(client):
    assert client.post("/api/shield/audit", json={"url": "https://example.com"}).status_code == 403


def test_header_evaluation():
    fs = shield.evaluate("https://x.test", 200, [("set-cookie", "sid=abc; Path=/"), ("server", "nginx/1.2")], {})
    titles = {f["title"] for f in fs}
    assert "HSTS header missing" in titles and "Cookie 'sid' lacks Secure, HttpOnly, SameSite" in titles
    assert "abc;" not in str(fs)


def test_workflow_states_and_document(client):
    wf = client.post("/api/workflows", json={"objective": "Check http://paypa1.top/login and make a report"}).json()
    assert wf["status"] == "planned" and [s["tool"] for s in wf["steps"]] == ["analyze_url", "summarize", "make_document"]
    done = client.post(f"/api/workflows/{wf['id']}/run", json={}).json()
    assert done["status"] == "completed" and all(s["status"] == "done" for s in done["steps"])
    rid = done["steps"][-1]["result"]["report_id"]
    for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK"), ("pptx", b"PK")):
        assert client.get(f"/api/reports/{rid}/export?format={fmt}").content.startswith(magic)
    assert client.post(f"/api/workflows/{wf['id']}/run", json={}).status_code == 400


def test_sensitive_step_needs_approval(client):
    fid = upload(client, "a.py", b"eval(x)\n")
    wf = client.post("/api/workflows", json={"objective": "Review this code", "file_id": fid}).json()
    assert wf["status"] == "awaiting_approval"
    assert client.post(f"/api/workflows/{wf['id']}/run", json={}).status_code == 403
    assert client.post(f"/api/workflows/{wf['id']}/run", json={"approved": True}).json()["status"] == "completed"


def test_failure_is_recorded(client):
    wf = client.post("/api/workflows", json={"objective": "Write me a poem"}).json()
    done = client.post(f"/api/workflows/{wf['id']}/run", json={}).json()
    assert done["status"] == "failed" and "GEMINI_API_KEY" in done["steps"][0]["error"]


def test_transient_errors_are_retried(monkeypatch):
    calls = []

    def flaky(args, ctx):
        calls.append(1)
        if len(calls) < 3:
            raise ai.AIError("busy", retryable=True)
        return {"text": "ok"}
    monkeypatch.setitem(engine.TOOLS["summarize"], "run", flaky)
    monkeypatch.setattr(engine.time, "sleep", lambda s: None)
    wf = engine.run(engine.create("say hi")["id"])
    assert wf["status"] == "completed" and wf["steps"][0]["attempts"] == 3


def test_ai_plan_cannot_invent_targets(monkeypatch):
    monkeypatch.setattr(ai, "configured", lambda: True)
    monkeypatch.setattr(ai, "generate", lambda *a, **k: '{"category":"x","steps":[{"tool":"audit_website","args":{"url":"https://victim.example"}}]}')
    wf = engine.create("tell me about security")
    assert wf["planner"].startswith("rules") and all(s["tool"] != "audit_website" for s in wf["steps"])


def test_ai_provider_failure(client, monkeypatch):
    assert client.post("/api/chat", json={"message": "hi"}).status_code == 503
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(429, request=httpx.Request("POST", "https://x")))
    assert "429" in client.post("/api/chat", json={"message": "hi"}).json()["detail"]
    assert client.get("/api/conversations").json() == []


def test_auth_and_csrf(client, monkeypatch):
    from fastapi.testclient import TestClient
    from main import app
    assert TestClient(app).post("/api/memory", json={"text": "x"}).status_code == 403
    monkeypatch.setenv("ULTRON_TOKEN", "s3cret")
    assert client.get("/api/reports").status_code == 401
    assert client.get("/api/reports", headers={"Authorization": "Bearer s3cret"}).status_code == 200


def test_input_validation(client):
    assert client.post("/api/files", files={"file": ("a.exe", b"MZ")}).status_code == 400
    assert client.post("/api/threat/url", json={"url": ""}).status_code == 422
    assert client.get("/api/messages").status_code == 404


def test_verification_by_rescan(client):
    a = client.post("/api/threat/url", json={"url": "http://bit.ly/a"}).json()
    b = client.post("/api/threat/url", json={"url": "http://bit.ly/a"}).json()
    r = client.post(f"/api/reports/{a['report_id']}/verify/{b['report_id']}").json()
    assert {f["status"] for f in r["findings"]} == {"still present on rescan"}


@pytest.mark.parametrize("path", ["/.env", "/main.py", "/config.py", "/data", "/README.md", "/..%2fmain.py"])
def test_private_files_are_not_served(client, path):
    assert client.get(path).status_code == 404


def test_web_app_is_served(client):
    assert 'src="./app.js"' in client.get("/").text and client.get("/app.js").status_code == 200


def test_public_mode_visitors_are_isolated(monkeypatch):
    from fastapi.testclient import TestClient
    from main import app
    monkeypatch.setenv("PUBLIC_MODE", "1")
    a, b = (TestClient(app, headers={"X-Ultron": "1"}) for _ in range(2))
    rid = a.post("/api/threat/url", json={"url": "http://bit.ly/a"}).json()["report_id"]
    fid = a.post("/api/files", files={"file": ("a.py", b"x=1")}).json()["id"]
    assert len(a.get("/api/reports").json()) == 1 and a.get(f"/api/reports/{rid}").status_code == 200
    assert b.get("/api/reports").json() == [] and b.get("/api/files").json() == []
    assert b.get(f"/api/reports/{rid}").status_code == 404
    assert b.get(f"/api/reports/{rid}/export").status_code == 404
    assert b.delete(f"/api/files/{fid}").status_code == 404
    assert b.post("/api/workflows", json={"objective": "review code", "file_id": fid}).status_code == 400
