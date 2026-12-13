from scanners import headers
from scoring import compute_score


def _data(h, url="https://example.com/"):
    return {"final_url": url, "status": 200, "headers": h, "blocked": None, "error": None}


GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


def test_all_good_scores_zero():
    assert compute_score(headers.evaluate(_data(GOOD))) == 0


def test_nothing_set_scores_high():
    assert compute_score(headers.evaluate(_data({}))) == 85


def test_plain_http_fails_hsts():
    ev = {e.id: e for e in headers.evaluate(_data(GOOD, "http://example.com/"))}
    assert ev["hdr_hsts"].status == "fail"


def test_weak_csp_and_short_hsts_warn():
    h = dict(GOOD, **{"content-security-policy": "script-src 'unsafe-inline'", "strict-transport-security": "max-age=60"})
    ev = {e.id: e for e in headers.evaluate(_data(h))}
    assert ev["hdr_csp"].status == "warn" and ev["hdr_hsts"].status == "warn"


def test_version_disclosure():
    ev = {e.id: e for e in headers.evaluate(_data(dict(GOOD, server="nginx/1.18.0")))}
    assert ev["hdr_server"].status == "warn"


def test_blocked_target_returns_info(monkeypatch):
    monkeypatch.setattr(headers, "fetch_headers", lambda u: {"blocked": "nope", "error": None})
    out = headers.check_headers("https://x.test")
    assert out[0].status == "info" and compute_score(out) == 0
