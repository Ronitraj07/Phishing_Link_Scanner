"""Small in-memory TTL cache. Nothing is written to disk and entries vanish on restart."""
import hashlib
import threading
import time

TTL_SECONDS = 300
MAX_ENTRIES = 500

_lock = threading.Lock()
_store = {}


def make_key(tool: str, url: str) -> str:
    return hashlib.sha256(f"{tool}\n{url}".encode()).hexdigest()


def get(key: str):
    now = time.monotonic()
    with _lock:
        item = _store.get(key)
        if not item:
            return None
        expires, value = item
        if expires <= now:
            _store.pop(key, None)
            return None
        return value


def set(key: str, value) -> None:
    now = time.monotonic()
    with _lock:
        if len(_store) >= MAX_ENTRIES:
            for k in [k for k, (exp, _) in _store.items() if exp <= now]:
                _store.pop(k, None)
            if len(_store) >= MAX_ENTRIES:
                _store.pop(min(_store, key=lambda k: _store[k][0]), None)
        _store[key] = (now + TTL_SECONDS, value)


def clear() -> None:
    with _lock:
        _store.clear()
