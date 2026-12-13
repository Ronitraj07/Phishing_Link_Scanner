import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api_mapping import build_response  # noqa: E402


def _scan(score, level, risks=None):
    return {
        "url": "https://example.test",
        "domain": "example.test",
        "confidence_score": score,
        "threat_level": level,
        "risk_factors": risks or [],
        "sources": {},
        "timestamp": "2026-01-01T00:00:00",
    }


def test_dangerous_is_phishing():
    out = build_response("x", _scan(0.9, "\U0001F534 DANGEROUS", ["\U0001F534 CRITICAL: Uses IP address instead of domain"]))
    assert out["is_phishing"] is True
    assert out["status"] == "Dangerous"
    assert out["details"]["confidence"] == 0.9
    assert out["details"]["threat_indicators"] == 1


def test_suspicious_is_phishing():
    assert build_response("x", _scan(0.65, "\U0001F7E1 SUSPICIOUS"))["is_phishing"] is True


def test_borderline_is_not_phishing_but_labelled():
    out = build_response("x", _scan(0.55, "\U0001F7E0 BORDERLINE"))
    assert out["is_phishing"] is False
    assert out["status"] == "Borderline"


def test_safe():
    out = build_response("x", _scan(0.01, "\u2705 SAFE", ["\u2705 Trusted domain"]))
    assert out["is_phishing"] is False
    assert out["status"] == "Safe"
    assert out["details"]["threat_indicators"] == 0


def test_missing_fields_do_not_crash():
    out = build_response("https://a.test", {})
    assert out["is_phishing"] is False
    assert out["url"] == "https://a.test"
    assert out["details"]["risk_factors"] == []
