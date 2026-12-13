"""Security header audit. Passive: GET with the body never read, redirects re-validated per hop."""
import re
from urllib.parse import urljoin, urlsplit

import requests

from models import Evidence, info, passed
from security.ssrf import TIMEOUT, USER_AGENT, BlockedTargetError, resolve_public
from security.validate import normalize_url

MAX_HOPS = 3
HSTS_MIN_AGE = 15552000  # 180 days


def fetch_headers(url: str, max_hops: int = MAX_HOPS) -> dict:
    """Return the final response headers (lower-cased keys). Never raises."""
    out = {"final_url": url, "status": None, "headers": {}, "blocked": None, "error": None}
    current = url
    for _ in range(max_hops + 1):
        try:
            current = normalize_url(current)
            parts = urlsplit(current)
            port = parts.port or (443 if parts.scheme == "https" else 80)
            resolve_public(parts.hostname, port)
        except (ValueError, BlockedTargetError) as exc:
            out["blocked"] = str(exc)
            return out
        try:
            resp = requests.get(current, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT,
                                allow_redirects=False, stream=True)
        except requests.RequestException:
            out["error"] = "Request failed or timed out"
            return out
        try:
            out["final_url"] = current
            out["status"] = resp.status_code
            out["headers"] = {k.lower(): v for k, v in resp.headers.items()}
        finally:
            resp.close()
        location = out["headers"].get("location")
        if resp.status_code in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            continue
        break
    return out


def _ev(id, label, status, weight, detail):
    return Evidence(id, label, status, weight, detail)


def evaluate(data: dict) -> list:
    h = data["headers"]
    https = urlsplit(data["final_url"]).scheme == "https"
    ev = []

    hsts = h.get("strict-transport-security", "")
    if not https:
        ev.append(_ev("hdr_hsts", "HSTS", "fail", 20, "The final page is served over plain HTTP, so HSTS cannot apply."))
    elif not hsts:
        ev.append(_ev("hdr_hsts", "HSTS", "fail", 20, "No Strict-Transport-Security header."))
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age >= HSTS_MIN_AGE:
            ev.append(passed("hdr_hsts", "HSTS", f"max-age is {age} seconds."))
        else:
            ev.append(_ev("hdr_hsts", "HSTS", "warn", 5, f"max-age is only {age} seconds (180 days or more is recommended)."))

    csp = h.get("content-security-policy", "")
    if not csp:
        ev.append(_ev("hdr_csp", "Content-Security-Policy", "fail", 25, "No Content-Security-Policy header."))
    elif "unsafe-eval" in csp or re.search(r"script-src[^;]*'unsafe-inline'", csp):
        ev.append(_ev("hdr_csp", "Content-Security-Policy", "warn", 8, "Policy allows unsafe-inline or unsafe-eval scripts."))
    else:
        ev.append(passed("hdr_csp", "Content-Security-Policy", "Policy is present."))

    if h.get("x-content-type-options", "").lower() == "nosniff":
        ev.append(passed("hdr_nosniff", "X-Content-Type-Options", "Set to nosniff."))
    else:
        ev.append(_ev("hdr_nosniff", "X-Content-Type-Options", "warn", 10, "Missing or not set to nosniff."))

    if h.get("x-frame-options") or "frame-ancestors" in csp:
        ev.append(passed("hdr_frame", "Clickjacking protection", "X-Frame-Options or frame-ancestors is set."))
    else:
        ev.append(_ev("hdr_frame", "Clickjacking protection", "warn", 15, "Neither X-Frame-Options nor CSP frame-ancestors is set."))

    if h.get("referrer-policy"):
        ev.append(passed("hdr_referrer", "Referrer-Policy", f"Set to {h['referrer-policy']}."))
    else:
        ev.append(_ev("hdr_referrer", "Referrer-Policy", "warn", 10, "No Referrer-Policy header."))

    if h.get("permissions-policy"):
        ev.append(passed("hdr_permissions", "Permissions-Policy", "Policy is present."))
    else:
        ev.append(_ev("hdr_permissions", "Permissions-Policy", "warn", 5, "No Permissions-Policy header."))

    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        ev.append(_ev("hdr_server", "Server version", "warn", 5, f"Server header reveals a version ({server})."))
    else:
        ev.append(passed("hdr_server", "Server version", "No version number exposed."))

    if h.get("x-powered-by"):
        ev.append(_ev("hdr_powered", "X-Powered-By", "warn", 5, f"Reveals the stack ({h['x-powered-by']})."))
    else:
        ev.append(passed("hdr_powered", "X-Powered-By", "Header not present."))
    return ev


def check_headers(url: str) -> list:
    data = fetch_headers(url)
    if data["blocked"]:
        return [info("hdr_blocked", "Target not scanned", data["blocked"])]
    if data["error"]:
        return [info("hdr_error", "Target unreachable", data["error"])]
    return evaluate(data)
