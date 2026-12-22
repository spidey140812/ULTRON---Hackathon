"""CodeGuard: static analysis only. Uploaded code is never imported, built or executed."""
import io
import json
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

import httpx

import config
from findings import finding, result
from security import find_secrets

RULES = Path(__file__).parent / "semgrep.yml"
CONFIG_RULES = [
    (r"(?i)\bdebug\s*=\s*true\b", "Debug mode enabled", "medium"),
    (r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]", "CORS allows every origin", "medium"),
    (r"(?i)verify_ssl\s*[:=]\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*.?0", "TLS verification disabled", "high"),
    (r"^\s*USER\s+root\s*$", "Container runs as root", "low"),
]
# Scanner config files inside an upload could be used to hide findings, so they are not written to disk.
IGNORED = {".semgrepignore", ".gitleaks.toml", ".gitleaksignore"}


def safe_files(name: str, data: bytes) -> dict[str, bytes]:
    """Expand an upload into {relative_path: bytes}, rejecting traversal and zip bombs."""
    if not name.lower().endswith(".zip"):
        return {PurePosixPath(name.replace("\\", "/")).name or "file.txt": data}
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("Not a valid zip file")
    infos = [i for i in z.infolist() if not i.is_dir()]
    if len(infos) > config.MAX_FILES or sum(i.file_size for i in infos) > config.MAX_UNZIPPED:
        raise ValueError("Archive is too large")
    out = {}
    for i in infos:
        p = PurePosixPath(i.filename)
        if p.is_absolute() or ".." in p.parts or "\\" in i.filename or ":" in i.filename:
            raise ValueError("Archive contains an unsafe path")
        if (i.external_attr >> 16) & 0o170000 == 0o120000:
            continue
        if {"node_modules", ".git", "__pycache__", "venv", ".venv"} & set(p.parts) or p.name in IGNORED:
            continue
        out[str(p)] = z.read(i)
    return out


def semgrep(root: Path):
    exe = shutil.which("semgrep")
    if not exe:
        return "Semgrep: not installed, skipped", []
    try:
        r = subprocess.run([exe, "scan", "--config", str(RULES), "--json", "--metrics=off", "--disable-version-check",
                            "--disable-nosem", "--no-git-ignore", "."], cwd=root, capture_output=True, text=True, timeout=180)
        items = json.loads(r.stdout)["results"]
    except (subprocess.TimeoutExpired, ValueError, KeyError):
        return "Semgrep: failed to run", []
    out = []
    for x in items:
        line = x["start"]["line"]
        out.append(finding(x["check_id"].split(".")[-1], "high" if x["extra"]["severity"] == "ERROR" else "medium",
                           x["extra"]["message"], x["extra"]["message"],
                           "Replace the unsafe construct with a safe API and validate input.", "medium",
                           f"{x['path']}:{line}", "Semgrep"))
    return "Semgrep (bundled rules)", out


def gitleaks(root: Path):
    exe = shutil.which("gitleaks")
    if not exe:
        return "Gitleaks: not installed, built-in secret patterns used", []
    with tempfile.TemporaryDirectory() as td:
        rep = Path(td) / "r.json"
        try:
            subprocess.run([exe, "dir", str(root), "--redact", "--report-format", "json", "--report-path", str(rep),
                            "--exit-code", "0", "--no-banner"], capture_output=True, timeout=120, check=True)
            items = json.loads(rep.read_text() or "[]")
        except (subprocess.SubprocessError, OSError, ValueError):
            return "Gitleaks: failed to run", []
    out = [finding(f"Exposed secret: {x['RuleID']}", "critical", "Value redacted", "Anyone with the code can use it",
                   "Revoke and rotate it, then load it from the environment.", "high",
                   f"{Path(x['File']).relative_to(root) if Path(x['File']).is_absolute() else x['File']}:{x['StartLine']}",
                   "Gitleaks") for x in items]
    return "Gitleaks", out


def parse_dependencies(files: dict[str, bytes]):
    deps = []
    for path, data in files.items():
        name = PurePosixPath(path).name
        text = data.decode("utf-8", "ignore")
        if re.fullmatch(r"requirements.*\.txt", name):
            for n, v in re.findall(r"(?m)^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==([A-Za-z0-9_.\-+]+)", text):
                deps.append(("PyPI", n, v, path))
        elif name == "package-lock.json":
            try:
                for k, v in json.loads(text).get("packages", {}).items():
                    if k and v.get("version"):
                        deps.append(("npm", k.split("node_modules/")[-1], v["version"], path))
            except (ValueError, AttributeError):
                pass
    return deps[:300]


def osv(deps):
    """Sends only package names and versions to api.osv.dev."""
    if not deps:
        return "OSV: no pinned dependencies found", []
    out = []
    try:
        r = httpx.post("https://api.osv.dev/v1/querybatch", timeout=20, json={"queries": [
            {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in deps]})
        r.raise_for_status()
        for (eco, n, v, path), res in zip(deps, r.json()["results"]):
            ids = [x["id"] for x in res.get("vulns", [])]
            if ids:
                out.append(finding(f"Vulnerable dependency: {n} {v}", "high", f"OSV advisories: {', '.join(ids[:8])}",
                                   "Known vulnerabilities affect this version",
                                   f"Upgrade {n}; see https://osv.dev/vulnerability/{ids[0]}", "high", path, "OSV"))
    except (httpx.HTTPError, KeyError, ValueError):
        return f"OSV: request failed, {len(deps)} dependencies NOT checked", []
    return f"OSV: {len(deps)} dependencies checked", out


def analyze(name: str, data: bytes, check_dependencies: bool = True) -> dict:
    files = safe_files(name, data)
    fs = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        s_status, s = semgrep(root)
        g_status, g = gitleaks(root)
    fs += s + g
    for rel, content in files.items():
        text = content.decode("utf-8", "ignore")
        for kind, line in find_secrets(text):
            fs.append(finding(f"Exposed secret: {kind}", "critical", "Value redacted and not stored",
                              "Anyone with the code can use this credential",
                              "Revoke and rotate it, then load it from an environment variable.",
                              "medium", f"{rel}:{line}", "Secret patterns"))
        for rx, title, sev in CONFIG_RULES:
            for m in re.finditer(rx, text, re.M):
                fs.append(finding(title, sev, f"Matched rule '{title}'", "Weakens the deployment's security",
                                  "Use a secure value in production.", "medium",
                                  f"{rel}:{text.count(chr(10), 0, m.start()) + 1}", "Config rules"))
    d_status, d = osv(parse_dependencies(files)) if check_dependencies else ("OSV: skipped by user", [])
    return result("code", f"{name} ({len(files)} files)", fs + d, [s_status, g_status, "Config rules", d_status],
                  "Static analysis with a limited rule set. It can miss issues and report false positives.")
