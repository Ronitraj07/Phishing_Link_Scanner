from models import Evidence, info, passed
from scoring import build_result, grade_for


def ev(status, weight=0, id="x"):
    return Evidence(id, id, status, weight, "")


def test_audit_labels_differ_from_phishing():
    bad = [ev("fail", 45)]
    assert build_result("phishing", "u", bad)["label"] == "Suspicious"
    assert build_result("headers", "u", bad)["label"] == "Needs hardening"
    assert build_result("dns", "u", bad)["label"] == "Gaps found"


def test_clean_audit_is_well_configured_with_grade_a():
    r = build_result("headers", "u", [passed("a", "a", "ok")])
    assert r["label"] == "Well configured" and r["grade"] == "A" and r["completed"] is True


def test_phishing_has_no_grade():
    assert build_result("phishing", "u", [passed("a", "a", "ok")])["grade"] is None


def test_info_only_result_is_not_scanned():
    r = build_result("dns", "u", [info("dns_ip", "skipped", "IP address")])
    assert r["label"] == "Not scanned" and r["completed"] is False and r["grade"] is None


def test_unknown_tool_falls_back_to_phishing_wording():
    assert build_result("other", "u", [ev("fail", 80)])["label"] == "Malicious"


def test_grade_boundaries():
    assert [grade_for(s) for s in (0, 9, 10, 24, 25, 44, 45, 64, 65, 100)] == list("AABBCCDDFF")
