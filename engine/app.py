import hmac
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import cache
from scanners import dns_records
from scanners import headers as headers_scan
from scanners import lexical, rdap, redirects, reputation, tls
from scoring import build_result
from security import turnstile
from security.ratelimit import SlidingWindowLimiter
from security.ssrf import safe_follow
from security.validate import normalize_url

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("engine")

app = FastAPI(title="SecScan engine", version="0.3.0", docs_url=None, redoc_url=None)

origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["POST", "GET"], allow_headers=["Content-Type"], allow_credentials=False)

limiter = SlidingWindowLimiter(int(os.getenv("RATE_LIMIT_REQUESTS", "10")), int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")))
PROXY_HOPS = int(os.getenv("TRUSTED_PROXY_HOPS", "1"))


class ScanIn(BaseModel):
    url: str = Field(max_length=2048)
    turnstile_token: str | None = Field(default=None, max_length=4096)


def client_ip(request: Request) -> str:
    """Work out the real client IP for rate limiting.

    When the web app calls the engine server-to-server it sends the visitor's IP in X-Client-IP plus a
    shared secret. The header is trusted only if the secret matches. Otherwise fall back to the
    proxy-appended end of X-Forwarded-For, which callers cannot spoof.
    """
    secret = os.getenv("ENGINE_SHARED_SECRET", "")
    sent = request.headers.get("x-engine-secret", "")
    forwarded = request.headers.get("x-client-ip", "").strip()
    if secret and forwarded and hmac.compare_digest(secret.encode(), sent.encode()):
        return forwarded[:64]
    xff = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    if PROXY_HOPS > 0 and len(xff) >= PROXY_HOPS:
        return xff[-PROXY_HOPS]
    return request.client.host if request.client else "unknown"


def gate(body: ScanIn, request: Request):
    """Rate limit, Turnstile and URL validation shared by every scan route.

    Returns (url, None) when the request may proceed, or (None, JSONResponse) when it was rate limited.
    Raises HTTPException for failed verification or invalid input.
    """
    ip = client_ip(request)
    allowed, retry = limiter.allow(ip)
    if not allowed:
        return None, JSONResponse({"error": "Too many requests"}, status_code=429, headers={"Retry-After": str(retry)})
    if not turnstile.verify(body.turnstile_token, ip):
        raise HTTPException(status_code=403, detail="Verification failed")
    try:
        return normalize_url(body.url), None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/health")
def health():
    return {"status": "ok", "version": app.version}


@app.post("/v1/scan/phishing")
def scan_phishing(body: ScanIn, request: Request):
    url, blocked = gate(body, request)
    if blocked:
        return blocked

    key = cache.make_key("phishing", url)
    hit = cache.get(key)
    if hit:
        return {**hit, "cached": True}

    # Log the host only, never the full URL (paths and queries can hold secrets).
    log.info("scan host=%s", urlsplit(url).hostname)

    evidence = lexical.analyze(url)
    chain = safe_follow(url)
    evidence += redirects.evidence_from_chain(chain, url)

    final = chain["final_url"] if not chain["blocked"] else url
    host = urlsplit(final).hostname or ""
    reg = lexical.registrable_domain(host)
    is_ip = any(e.id == "ip_host" and e.status == "fail" for e in evidence)

    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = []
        if not chain["blocked"] and not is_ip:
            jobs.append(pool.submit(rdap.check_domain_age, reg))
        if not chain["blocked"] and urlsplit(final).scheme == "https":
            jobs.append(pool.submit(tls.check_tls, host, urlsplit(final).port or 443))
        jobs.append(pool.submit(reputation.all_checks, url))
        for job in jobs:
            try:
                out = job.result(timeout=20)
            except Exception:
                log.exception("check failed")
                continue
            evidence += out if isinstance(out, list) else [out]

    result = build_result("phishing", url, evidence)
    cache.set(key, result)
    return result


@app.post("/v1/scan/headers")
def scan_headers(body: ScanIn, request: Request):
    url, blocked = gate(body, request)
    if blocked:
        return blocked

    key = cache.make_key("headers", url)
    hit = cache.get(key)
    if hit:
        return {**hit, "cached": True}

    log.info("headers host=%s", urlsplit(url).hostname)
    result = build_result("headers", url, headers_scan.check_headers(url))
    cache.set(key, result)
    return result


@app.post("/v1/scan/dns")
def scan_dns(body: ScanIn, request: Request):
    url, blocked = gate(body, request)
    if blocked:
        return blocked

    key = cache.make_key("dns", url)
    hit = cache.get(key)
    if hit:
        return {**hit, "cached": True}

    log.info("dns host=%s", urlsplit(url).hostname)
    result = build_result("dns", url, dns_records.check_dns(url))
    cache.set(key, result)
    return result
