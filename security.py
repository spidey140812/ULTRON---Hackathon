"""Secret detection/redaction, rate limiting and the SSRF guard."""
import ipaddress
import re
import socket
import time
from collections import defaultdict, deque

SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Bearer token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._\-]{20,})")),
    ("Hardcoded credential", re.compile(
        r"""(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\w*["']?\s*[:=]\s*["']([^"'\s]{6,})["']""")),
    ("Credential in URL", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:([^\s/@]+)@")),
]
_PLACEHOLDER = re.compile(r"(?i)^(changeme|example|your[_-].*|x{4,}|\*+|<.*>|\$\{.*\}|\[REDACTED\])$")


def find_secrets(text: str):
    """Yields (kind, line_number). Never returns the secret value itself."""
    for kind, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if not _PLACEHOLDER.match(value):
                yield kind, text.count("\n", 0, m.start()) + 1


def redact(text: str) -> str:
    for _, pat in SECRET_PATTERNS:
        def sub(m):
            if m.groups():
                s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
                return m.group(0)[:s] + "[REDACTED]" + m.group(0)[e:]
            return "[REDACTED]"
        text = pat.sub(sub, text)
    return text


_hits: dict[str, deque] = defaultdict(deque)


def rate_ok(key: str, limit: int = 120, window: int = 60) -> bool:
    now = time.time()
    q = _hits[key]
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


def resolve_public(host: str, port: int) -> str:
    """Resolve once and reject anything that is not a public address. Callers connect to the returned IP."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError(f"Could not resolve {host}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise ValueError("Refusing to scan private, loopback or reserved addresses")
    return infos[0][4][0]
