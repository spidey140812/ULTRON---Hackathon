"""Shield: one passive HEAD request plus a TLS handshake against a site the user is authorized to assess."""
import socket
import ssl
import time
from http.client import HTTPResponse
from urllib.parse import urlsplit

from findings import finding, result
from security import resolve_public

HEADERS = [
    ("strict-transport-security", "HSTS header missing", "medium", "Browsers may connect over plain HTTP",
     "Send Strict-Transport-Security: max-age=31536000"),
    ("content-security-policy", "Content-Security-Policy missing", "medium", "Less protection against XSS",
     "Define a restrictive CSP"),
    ("x-content-type-options", "X-Content-Type-Options missing", "low", "MIME sniffing is possible", "Send nosniff"),
    ("referrer-policy", "Referrer-Policy missing", "low", "URLs may leak to other sites",
     "Send strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy missing", "info", "Browser features are not restricted",
     "Disable unused features"),
]


def _head(ip, host, port, path, tls):
    sock = socket.create_connection((ip, port), timeout=8)
    info = {}
    try:
        if tls:
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert()
            info = {"version": sock.version(), "cipher": sock.cipher()[0], "expires": cert.get("notAfter", "")}
        default = 443 if tls else 80
        hh = host if port == default else f"{host}:{port}"
        sock.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {hh}\r\nUser-Agent: ULTRON-Shield\r\nConnection: close\r\n\r\n".encode())
        r = HTTPResponse(sock, method="HEAD")
        r.begin()
        return r.status, [(k.lower(), v) for k, v in r.getheaders()], info
    finally:
        sock.close()


def evaluate(url: str, status: int, headers: list, tls: dict) -> list[dict]:
    h = dict(headers)
    fs = []

    def add(title, sev, evidence, impact, fix, conf="high"):
        fs.append(finding(title, sev, evidence, impact, fix, conf, url, "Shield"))

    https = url.startswith("https://")
    for name, title, sev, impact, fix in HEADERS:
        if name not in h and (https or name != "strict-transport-security"):
            add(title, sev, f"Response (HTTP {status}) has no {name} header", impact, fix)
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        add("Clickjacking protection missing", "medium", "No X-Frame-Options or frame-ancestors",
            "The page can be framed by other sites", "Add frame-ancestors 'none'")
    for k, v in headers:
        if k == "set-cookie":
            cookie = v.split("=")[0]
            attrs = [a.strip().lower() for a in v.split(";")[1:]]
            missing = [n for n, ok in (("Secure", "secure" in attrs), ("HttpOnly", "httponly" in attrs),
                                       ("SameSite", any(a.startswith("samesite") for a in attrs))) if not ok]
            if missing:
                add(f"Cookie '{cookie}' lacks {', '.join(missing)}", "medium", f"Set-Cookie for {cookie} (value omitted)",
                    "Session theft or cross-site misuse may be easier", "Set the missing attributes")
    if any(c.isdigit() for c in h.get("server", "")):
        add("Server version disclosed", "low", f"Server: {h['server']}", "Helps attackers match known bugs",
            "Remove the version from the header")
    if "x-powered-by" in h:
        add("Technology disclosed", "info", f"X-Powered-By: {h['x-powered-by']}", "Reveals the stack", "Remove the header")
    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials") == "true":
        add("Unsafe CORS combination", "high", "ACAO * with credentials", "Signals a misconfigured policy",
            "Allow only trusted origins")
    if tls.get("version") in ("TLSv1", "TLSv1.1"):
        add("Outdated TLS version", "high", tls["version"], "Weak transport security", "Require TLS 1.2 or newer")
    if tls.get("expires"):
        days = int((ssl.cert_time_to_seconds(tls["expires"]) - time.time()) / 86400)
        if days < 21:
            add("Certificate expires soon", "medium", f"{days} days left", "The site will show errors", "Renew it")
    return fs


def audit(url: str, authorized: bool) -> dict:
    if not authorized:
        raise PermissionError("Confirm that you are authorized to assess this website")
    if "://" not in url:
        url = "https://" + url
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username:
        raise ValueError("Enter a plain http(s) URL")
    tls = u.scheme == "https"
    port = u.port or (443 if tls else 80)
    if port not in (80, 443, 8080, 8443):
        raise ValueError("Only web ports are allowed")
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if any(c in path for c in " \r\n"):
        raise ValueError("The URL path contains invalid characters")
    ip = resolve_public(u.hostname, port)
    try:
        status, headers, info = _head(ip, u.hostname, port, path, tls)
    except ssl.SSLCertVerificationError as e:
        f = finding("TLS certificate verification failed", "critical", e.verify_message, "Visitors cannot trust the site",
                    "Install a valid certificate for this host", "high", url, "Shield")
        return result("website", url, [f], ["TLS handshake"], "Headers were not checked.")
    except (OSError, ValueError) as e:
        raise ValueError(f"Could not connect: {type(e).__name__}")
    fs = evaluate(url, status, headers, info)
    if not tls:
        fs.append(finding("Assessed over plain HTTP", "high", url, "Traffic is unencrypted", "Serve over HTTPS",
                          "high", url, "Shield"))
    return result("website", url, fs, ["HEAD request", "TLS handshake"],
                  "Passive check of one URL. Redirects are not followed and no vulnerabilities were exploited.",
                  http_status=status, tls=info, redirect=dict(headers).get("location", ""))
