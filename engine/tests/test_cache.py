import cache


def test_roundtrip_and_expiry(monkeypatch):
    cache.clear()
    now = [1000.0]
    monkeypatch.setattr(cache.time, "monotonic", lambda: now[0])
    k = cache.make_key("headers", "https://a.test/")
    assert cache.get(k) is None
    cache.set(k, {"score": 1})
    assert cache.get(k) == {"score": 1}
    now[0] += cache.TTL_SECONDS + 1
    assert cache.get(k) is None


def test_eviction_caps_size(monkeypatch):
    cache.clear()
    monkeypatch.setattr(cache, "MAX_ENTRIES", 3)
    for i in range(10):
        cache.set(str(i), i)
    assert len(cache._store) <= 3


def test_keys_differ_by_tool():
    assert cache.make_key("a", "u") != cache.make_key("b", "u")
