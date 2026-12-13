from scanners.lexical import analyze, levenshtein, registrable_domain


def by_id(url):
    return {e.id: e for e in analyze(url)}


def test_registrable_domain():
    assert registrable_domain("a.b.example.com") == "example.com"
    assert registrable_domain("shop.example.co.uk") == "example.co.uk"


def test_levenshtein():
    assert levenshtein("paypal", "paypa1") == 1
    assert levenshtein("abc", "abc") == 0


def test_clean_site_has_no_findings():
    ev = by_id("https://www.wikipedia.org/wiki/Phishing")
    assert all(e.status in ("pass", "info") for e in ev.values())


def test_real_brand_domain_is_not_flagged():
    ev = by_id("https://accounts.google.com/signin")
    assert ev["typosquat"].status == "pass"
    assert ev["brand_host"].status == "pass"


def test_digit_substitution_typosquat():
    assert by_id("https://paypa1.com/login")["typosquat"].status == "fail"


def test_one_character_typo():
    assert by_id("https://gooogle.com")["typosquat"].status == "fail"


def test_brand_in_unrelated_host():
    assert by_id("https://paypal.secure-check.example/login")["brand_host"].status == "fail"


def test_ip_host_and_http():
    ev = by_id("http://192.0.2.10/login")
    assert ev["ip_host"].status == "fail"
    assert ev["https"].status == "fail"


def test_decimal_ip_host():
    assert by_id("http://3232235777/")["ip_host"].status == "fail"


def test_userinfo_trick():
    assert by_id("https://paypal.com@evil.example/")["userinfo"].status == "fail"


def test_mixed_script_homograph():
    assert by_id("https://p\u0430ypal.com")["punycode"].status == "fail"


def test_punycode_label_warns_or_fails():
    assert by_id("https://xn--80ak6aa92e.com")["punycode"].status in ("warn", "fail")


def test_shortener_and_tld():
    assert by_id("https://bit.ly/abc")["shortener"].status == "warn"
    assert by_id("https://free-gift.top/")["tld"].status == "warn"


def test_long_url_and_params():
    ev = by_id("https://example.com/?password=1&x=" + "a" * 220)
    assert ev["length"].status == "fail"
    assert ev["params"].status == "fail"
