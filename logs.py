"""Sentinel: parses auth and web access logs. Observations are counted evidence; explanations are labelled."""
import re
from collections import Counter, defaultdict

from findings import finding, result
from security import redact

SYSLOG = re.compile(r"^(?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ \S+: (?P<msg>.*)$")
ISO = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)\S*\s+(?P<msg>.*)$")
ACCESS = re.compile(r'^(?P<ip>[\da-fA-F.:]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3})')
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PROBES = re.compile(r"(?i)(\.\./|%2e%2e|/\.env|/\.git|/wp-admin|/phpmyadmin|union(\s|\+|%20)+select|<script|%3cscript|/etc/passwd)")


def parse(text: str) -> list[dict]:
    events = []
    for n, line in enumerate(text.splitlines()[:20000], 1):
        if not line.strip():
            continue
        line = redact(line[:2000])
        kind, ip, ts = "other", "", ""
        if m := ACCESS.match(line):
            ip, ts, status, req = m["ip"], m["ts"], int(m["status"]), m["req"]
            kind = "web_probe" if PROBES.search(req) else "http_denied" if status in (401, 403) else \
                   "http_error" if status >= 500 else "http_ok"
        else:
            if m := (SYSLOG.match(line) or ISO.match(line)):
                ts = m["ts"]
            if found := IP.search(line):
                ip = found[0]
            if re.search(r"(?i)failed (password|login)|authentication failure|invalid user", line):
                kind = "auth_fail"
            elif re.search(r"(?i)accepted (password|publickey)|login success", line):
                kind = "auth_ok"
            elif re.search(r"(?i)sudo:.*COMMAND=|new user|useradd", line):
                kind = "privilege"
        events.append({"line": n, "time": ts, "ip": ip, "type": kind, "text": line})
    return events


def analyze(name: str, text: str) -> dict:
    events = parse(text)
    if not events:
        raise ValueError("The log is empty")
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"] or "unknown"].append(e)
    fs = []

    def add(title, sev, rows, why, fix, conf="medium"):
        sample = "\n".join(f"line {r['line']}: {r['text'][:160]}" for r in rows[:3])
        fs.append(finding(title, sev, f"{len(rows)} matching events. {sample}", why, fix, conf, name, "Log rules"))

    for ip, rows in by_ip.items():
        fails = [r for r in rows if r["type"] == "auth_fail"]
        ok_after = [r for r in rows if r["type"] == "auth_ok" and fails and r["line"] > fails[0]["line"]]
        if len(fails) >= 5 and ok_after:
            add(f"Successful login after repeated failures from {ip}", "critical", fails + ok_after,
                "Possible explanation: a guessed password. A user mistyping is also possible.",
                "Confirm with the account owner; reset the password, end sessions, enable MFA.")
        elif len(fails) >= 5:
            add(f"Repeated failed logins from {ip}", "high", fails, "Possible explanation: password guessing.",
                "Rate-limit or block the source and require MFA.")
        probes = [r for r in rows if r["type"] == "web_probe"]
        if probes:
            add(f"Requests for sensitive paths or injection strings from {ip}", "medium", probes,
                "Possible explanation: automated vulnerability scanning.",
                "Confirm those paths are not exposed; consider a WAF rule.")
        denied = [r for r in rows if r["type"] == "http_denied"]
        if len(denied) >= 10:
            add(f"Many denied requests from {ip}", "medium", denied, "Possible explanation: enumeration or a broken client.",
                "Review the client and apply rate limits.", "low")
    priv = [e for e in events if e["type"] == "privilege"]
    if priv:
        add("Privilege or account changes", "low", priv, "May be normal administration.", "Check each was expected.", "low")
    counts = Counter(e["type"] for e in events)
    top = Counter(e["ip"] for e in events if e["ip"]).most_common(5)
    buckets = defaultdict(Counter)
    for e in events:
        if e["time"]:
            key = e["time"].split(":")
            key = ":".join(key[:3]) if "/" in e["time"] else ":".join(key[:2])
            buckets[key][e["type"]] += 1
    summary = (f"Observed: {len(events)} events, {counts['auth_fail']} failed logins, {counts['auth_ok']} successful "
               f"logins, {counts['web_probe']} probe requests, {len(by_ip)} distinct sources.")
    return result("logs", name, fs, ["Log parser", "Pattern rules"],
                  "Rule-based. Explanations are interpretations, not proof. Unmatched lines may still matter.",
                  summary=summary, event_counts=dict(counts), top_sources=top,
                  timeline=[{"time": k, **v} for k, v in list(buckets.items())[:120]])
