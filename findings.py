import hashlib

ORDER = ["critical", "high", "medium", "low", "info"]


def finding(title, severity, evidence, impact, remediation, confidence="medium", location="", tool="ULTRON rules"):
    fp = hashlib.sha256(f"{title}|{location.split(':')[0]}|{tool}".encode()).hexdigest()[:16]
    return {"title": title, "severity": severity, "evidence": evidence, "impact": impact,
            "remediation": remediation, "confidence": confidence, "location": location, "tool": tool,
            "status": "open (not verified)", "fingerprint": fp}


def result(kind, scope, findings, tools, limitations, **extra):
    findings = sorted(findings, key=lambda f: ORDER.index(f["severity"]))
    return {"kind": kind, "scope": scope, "findings": findings, "tools": tools, "limitations": limitations,
            "counts": {s: sum(f["severity"] == s for f in findings) for s in ORDER}, **extra}
