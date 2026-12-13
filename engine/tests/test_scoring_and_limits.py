from models import Evidence
from scoring import compute_score, verdict_for
from security.ratelimit import SlidingWindowLimiter


def test_verdict_thresholds():
    assert verdict_for(0) == "safe"
    assert verdict_for(29) == "safe"
    assert verdict_for(30) == "suspicious"
    assert verdict_for(69) == "suspicious"
    assert verdict_for(70) == "malicious"


def test_only_warn_and_fail_count():
    ev = [Evidence("a", "a", "pass", 0, ""), Evidence("b", "b", "warn", 10, ""), Evidence("c", "c", "fail", 20, ""), Evidence("d", "d", "info", 50, "")]
    assert compute_score(ev) == 30


def test_score_is_capped():
    ev = [Evidence(str(i), "x", "fail", 40, "") for i in range(5)]
    assert compute_score(ev) == 100


def test_reputation_hit_floors_score():
    ev = [Evidence("rep_urlhaus", "URLhaus", "fail", 60, "")]
    assert compute_score(ev) == 85


def test_rate_limiter_blocks_then_recovers():
    lim = SlidingWindowLimiter(2, 60)
    assert lim.allow("ip", now=0)[0]
    assert lim.allow("ip", now=1)[0]
    allowed, retry = lim.allow("ip", now=2)
    assert not allowed and retry > 0
    assert lim.allow("other", now=2)[0]
    assert lim.allow("ip", now=61)[0]
