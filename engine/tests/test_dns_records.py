from scanners import dns_records as dr
from scoring import compute_score


def base(**kw):
    d = {"domain": "example.com", "a": ["93.184.216.34"], "aaaa": [], "ns": ["a.ns.test", "b.ns.test"],
         "mx": ["10 mail.example.com"], "txt": ["v=spf1 include:_spf.example.com -all"],
         "dmarc": ["v=DMARC1; p=reject; rua=mailto:r@example.com"], "caa": ["0 issue \"letsencrypt.org\""],
         "ds": ["12345 13 2 ABCDEF"], "dkim": ["google"], "nx": False, "errors": []}
    d.update(kw)
    return d


def by_id(ev):
    return {e.id: e for e in ev}


def test_fully_configured_scores_zero():
    assert compute_score(dr.evaluate(base())) == 0


def test_nxdomain_fails_hard():
    ev = dr.evaluate(base(nx=True))
    assert len(ev) == 1 and ev[0].status == "fail" and compute_score(ev) == 40


def test_mail_domain_without_spf_and_dmarc():
    ev = by_id(dr.evaluate(base(txt=[], dmarc=[])))
    assert ev["dns_spf"].status == "warn" and ev["dns_spf"].weight == 15
    assert ev["dns_dmarc"].status == "warn" and ev["dns_dmarc"].weight == 20


def test_no_mail_domain_is_lenient():
    ev = by_id(dr.evaluate(base(mx=[], txt=[], dmarc=[])))
    assert ev["dns_spf"].status == "info"
    assert ev["dns_dmarc"].weight == 5


def test_spf_permissive_and_duplicate():
    assert by_id(dr.evaluate(base(txt=["v=spf1 +all"])))["dns_spf"].status == "fail"
    assert by_id(dr.evaluate(base(txt=["v=spf1 -all", "v=spf1 ~all"])))["dns_spf"].status == "fail"
    assert by_id(dr.evaluate(base(txt=["v=spf1 ip4:1.2.3.4 ~all"])))["dns_spf"].weight == 3


def test_dmarc_monitor_only_warns():
    ev = by_id(dr.evaluate(base(dmarc=["v=DMARC1; p=none"])))
    assert ev["dns_dmarc"].status == "warn" and ev["dns_dmarc"].weight == 10


def test_failed_lookups_are_skipped_not_penalised():
    ev = by_id(dr.evaluate(base(txt=[], dmarc=[], ds=[], errors=["txt", "dmarc", "ds"])))
    assert "dns_spf" not in ev and "dns_dmarc" not in ev and "dns_dnssec" not in ev
    assert ev["dns_partial"].status == "info"


def test_single_nameserver_and_no_dnssec():
    ev = by_id(dr.evaluate(base(ns=["a.ns.test"], ds=[])))
    assert ev["dns_ns"].status == "warn" and ev["dns_dnssec"].status == "warn"
