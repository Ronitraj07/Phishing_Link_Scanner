"""Maps scanner.scan() output to the JSON contract the frontend reads.

scan() returns confidence_score (0-1 risk score), threat_level and risk_factors.
The frontend reads is_phishing, status and details.confidence.
"""
import re

# Scores at or above this are treated as phishing (SUSPICIOUS and DANGEROUS in scanner.py).
PHISHING_THRESHOLD = 0.65


def _clean_label(level):
    label = re.sub(r"[^A-Za-z ]", "", level or "").strip().title()
    return label or "Unknown"


def build_response(url, result):
    score = float(result.get("confidence_score") or 0.0)
    risk_factors = list(result.get("risk_factors") or [])
    flagged = [r for r in risk_factors if str(r).startswith(("\U0001F534", "\U0001F7E1"))]

    return {
        "url": result.get("url") or url,
        "is_phishing": score >= PHISHING_THRESHOLD,
        "status": _clean_label(result.get("threat_level")),
        "threat_level": result.get("threat_level"),
        "details": {
            # 0-1 risk score from the weighted checks (higher means riskier)
            "confidence": round(score, 2),
            "threat_indicators": len(flagged),
            "risk_factors": risk_factors,
            "domain": result.get("domain") or "",
        },
        "sources": result.get("sources") or {},
        "scan_results": [],
        "timestamp": result.get("timestamp"),
    }
