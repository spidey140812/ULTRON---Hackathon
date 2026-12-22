"""ThreatScan: offline heuristics plus optional Google Safe Browsing. Submitted links are never opened."""
import ipaddress
import re
from urllib.parse import urlsplit

import httpx

import config
from findings import finding, result
from security import redact

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy", "cutt.ly", "shorturl.at"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work"}
BRANDS = {"paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com", "apple": "apple.com",
          "amazon": "amazon.com", "netflix": "netflix.com", "facebook": "facebook.com", "instagram": "instagram.com",
          "whatsapp": "whatsapp.com", "paytm": "paytm.com", "flipkart": "flipkart.com", "github": "github.com"}
LIMITS = ("Heuristic and reputation checks only. The link was not opened or rendered. "
          "No finding does NOT mean the URL or message is safe.")


def _f(title, sev, evidence, why, conf="medium", loc=""):
    return finding(title, sev, evidence, why, "Do not open it or enter credentials. Verify through a channel you already trust.",
                   conf, loc)


def url_findings(raw: str) -> list[dict]:
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        u = urlsplit(raw)
        host = (u.hostname or "").rstrip(".").lower()
        port = u.port
    except ValueError:
        raise ValueError("That is not a valid URL")
    if u.scheme not in ("http", "https") or not host:
        raise ValueError("Only http and https URLs can be analyzed")
    out = []
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    labels = host.split(".")
    if u.scheme == "http":
        out.append(_f("No HTTPS", "low", "URL uses http://", "Traffic can be read or altered in transit", "high", host))
    if "@" in u.netloc:
        out.append(_f("Text before @ hides the real host", "high", f"The real destination is {host}",
                      "A familiar name placed before @ can mislead", "high", host))
    if is_ip:
        out.append(_f("IP address instead of a domain", "medium", host, "Legitimate login pages rarely use raw IPs", loc=host))
    if any(l.startswith("xn--") for l in labels) or not host.isascii():
        out.append(_f("Internationalized (lookalike-capable) domain", "high", host,
                      "Non-Latin characters can imitate other letters", loc=host))
    if host in SHORTENERS:
        out.append(_f("URL shortener", "medium", host, "The final destination is hidden", "high", host))
    if not is_ip and labels[-1] in RISKY_TLDS:
        out.append(_f("Frequently abused top-level domain", "low", "." + labels[-1], "A weak signal on its own", "low", host))
    if not is_ip and len(labels) > 4:
        out.append(_f("Unusually many subdomains", "low", host, "Used to push the real domain out of view", "low", host))
    if port not in (None, 80, 443):
        out.append(_f("Non-standard port", "low", str(port), "Uncommon for public websites", "low", host))
    squashed = host.replace("-", "").replace("0", "o").replace("1", "l").replace("rn", "m")
    for brand, domain in BRANDS.items():
        if brand in squashed and host != domain and not host.endswith("." + domain):
            out.append(_f(f"Possible {brand} impersonation", "high", f"'{host}' is not {domain} or a subdomain of it",
                          "Lookalike domains are a common phishing technique", "medium", host))
            break
    words = [w for w in ("login", "verify", "secure", "account", "update", "reset", "wallet", "bonus", "gift")
             if w in (host + u.path + "?" + u.query).lower()]
    if words:
        out.append(_f("Credential or lure wording in URL", "low", ", ".join(words), "Common in phishing links", "low", host))
    return out


def safe_browsing(url: str):
    """Returns (status_text, findings)."""
    key = config.get("SAFE_BROWSING_API_KEY")
    if not key:
        return "Google Safe Browsing: not configured, not checked", []
    body = {"client": {"clientId": "ultron", "clientVersion": "1"}, "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"], "platformTypes": ["ANY_PLATFORM"],
        "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        r = httpx.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", json=body,
                       headers={"x-goog-api-key": key}, timeout=10)
        r.raise_for_status()
    except httpx.HTTPError:
        return "Google Safe Browsing: request failed, not checked", []
    m = r.json().get("matches", [])
    f = [_f("Listed by Google Safe Browsing", "critical", ", ".join(x["threatType"] for x in m),
            "A threat-intelligence source flags this URL", "high")] if m else []
    return "Google Safe Browsing: checked", f


def analyze_url(url: str) -> dict:
    fs = url_findings(url)
    status, more = safe_browsing(url)
    return _verdict("threat-url", url[:300], fs + more, ["URL heuristics", status])


CUES = [
    ("Urgency or threat", "medium", r"\b(urgent|immediately|within \d+ (hours|minutes)|suspended|locked|final warning|act now|expires? today)\b"),
    ("Asks for credentials or codes", "high", r"\b(otp|one[- ]time|password|pin|cvv|verification code|verify your (account|identity)|confirm your)\b"),
    ("Money or prize lure", "medium", r"\b(won|winner|prize|lottery|refund|cashback|reward|free gift|claim)\b"),
    ("Unusual payment request", "high", r"\b(gift cards?|wire transfer|bitcoin|crypto|western union|processing fee)\b"),
    ("Generic greeting", "low", r"\bdear (customer|user|sir|madam|account holder)\b"),
]


def analyze_message(text: str) -> dict:
    fs = []
    for title, sev, rx in CUES:
        hits = sorted({m.group(0).lower() for m in re.finditer(rx, text, re.I)})
        if hits:
            fs.append(_f(title, sev, "Matched: " + ", ".join(hits[:6]), "A common social-engineering cue"))
    for url in re.findall(r"""(?:https?://|www\.)[^\s<>"')]+""", text)[:5]:
        try:
            fs += url_findings(url.rstrip(".,;"))
        except ValueError:
            pass
    return _verdict("threat-message", text[:120], fs, ["Message cue rules", "URL heuristics"])


def _verdict(kind, scope, fs, tools):
    weights = {"critical": 100, "high": 35, "medium": 18, "low": 7, "info": 0}
    score = min(100, sum(weights[f["severity"]] for f in fs))
    verdict = ("High risk indicators" if score >= 60 else "Suspicious indicators" if score >= 25
               else "Weak indicators" if score else "No indicators detected (not proof of safety)")
    return result(kind, redact(scope), fs, tools, LIMITS, score=score, verdict=verdict)
