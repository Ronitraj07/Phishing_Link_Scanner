from datetime import datetime, timezone

SAFE_BELOW = 30
MALICIOUS_FROM = 70
REPUTATION_FLOOR = 85


def verdict_for(score: int) -> str:
    if score >= MALICIOUS_FROM:
        return "malicious"
    if score >= SAFE_BELOW:
        return "suspicious"
    return "safe"


def compute_score(evidence) -> int:
    """Sum of weights from warn/fail checks, capped at 100. A confirmed reputation hit floors the score."""
    total = sum(e.weight for e in evidence if e.status in ("warn", "fail"))
    if any(e.id.startswith("rep_") and e.status == "fail" for e in evidence):
        total = max(total, REPUTATION_FLOOR)
    return min(100, total)


def build_result(tool: str, target: str, evidence) -> dict:
    score = compute_score(evidence)
    return {
        "tool": tool,
        "target": target,
        "score": score,
        "verdict": verdict_for(score),
        "evidence": [e.to_dict() for e in evidence],
        "scannedAt": datetime.now(timezone.utc).isoformat(),
    }
