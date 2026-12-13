from datetime import datetime, timezone

SAFE_BELOW = 30
MALICIOUS_FROM = 70
REPUTATION_FLOOR = 85

# Display wording per tool. The machine-readable "verdict" stays safe/suspicious/malicious
# so the UI can pick colours and icons; "label" is what the person reads.
LABELS = {
    "phishing": {"safe": "Safe", "suspicious": "Suspicious", "malicious": "Malicious"},
    "headers": {"safe": "Well configured", "suspicious": "Needs hardening", "malicious": "Poorly configured"},
    "dns": {"safe": "Well configured", "suspicious": "Gaps found", "malicious": "Serious gaps"},
}
AUDIT_TOOLS = {"headers", "dns"}
NOT_SCANNED = "Not scanned"


def verdict_for(score: int) -> str:
    if score >= MALICIOUS_FROM:
        return "malicious"
    if score >= SAFE_BELOW:
        return "suspicious"
    return "safe"


def grade_for(score: int) -> str:
    """Letter grade for configuration audits. Lower risk is better."""
    if score <= 9:
        return "A"
    if score <= 24:
        return "B"
    if score <= 44:
        return "C"
    if score <= 64:
        return "D"
    return "F"


def compute_score(evidence) -> int:
    """Sum of weights from warn/fail checks, capped at 100. A confirmed reputation hit floors the score."""
    total = sum(e.weight for e in evidence if e.status in ("warn", "fail"))
    if any(e.id.startswith("rep_") and e.status == "fail" for e in evidence):
        total = max(total, REPUTATION_FLOOR)
    return min(100, total)


def build_result(tool: str, target: str, evidence) -> dict:
    score = compute_score(evidence)
    verdict = verdict_for(score)
    # A scan that only produced info lines (target blocked or unreachable) did not actually assess anything.
    completed = any(e.status in ("pass", "warn", "fail") for e in evidence)
    labels = LABELS.get(tool, LABELS["phishing"])
    return {
        "tool": tool,
        "target": target,
        "score": score,
        "verdict": verdict,
        "label": labels[verdict] if completed else NOT_SCANNED,
        "grade": grade_for(score) if completed and tool in AUDIT_TOOLS else None,
        "completed": completed,
        "evidence": [e.to_dict() for e in evidence],
        "scannedAt": datetime.now(timezone.utc).isoformat(),
    }
