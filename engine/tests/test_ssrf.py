import pytest

from security import ssrf
from security.ssrf import BlockedTargetError, is_public_ip, resolve_public, safe_follow
from security.validate import normalize_url


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"])
def test_non_public_ips_blocked(ip):
    assert not is_public_ip(ip)


def test_public_ip_allowed():
    assert is_public_ip("93.184.216.34")


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "2130706433", "0x7f000001"])
def test_resolve_blocks_internal_literals(host):
    with pytest.raises(BlockedTargetError):
        resolve_public(host, 80)


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "http://exa mple.com", "https://example.com:22", "http://" + "a" * 2100])
def test_normalize_rejects(raw):
    with pytest.raises(ValueError):
        normalize_url(raw)


def test_normalize_adds_scheme():
    assert normalize_url("example.com/login") == "https://example.com/login"


def test_redirect_to_metadata_is_blocked_and_not_requested(monkeypatch):
    calls = []

    def fake_request(url):
        calls.append(url)
        return 302, "http://169.254.169.254/latest/meta-data/"

    monkeypatch.setattr(ssrf, "_request", fake_request)
    result = safe_follow("http://93.184.216.34/start")
    assert result["blocked"]
    assert calls == ["http://93.184.216.34/start"]


def test_redirect_loop_detected(monkeypatch):
    monkeypatch.setattr(ssrf, "_request", lambda url: (302, "http://93.184.216.34/a"))
    result = safe_follow("http://93.184.216.34/a")
    assert result["loop"]


def test_hop_limit(monkeypatch):
    counter = {"n": 0}

    def fake_request(url):
        counter["n"] += 1
        return 302, f"http://93.184.216.34/{counter['n']}"

    monkeypatch.setattr(ssrf, "_request", fake_request)
    result = safe_follow("http://93.184.216.34/0", max_hops=3)
    assert result["truncated"]
    assert counter["n"] <= 4
