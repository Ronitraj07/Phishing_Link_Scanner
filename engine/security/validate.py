import re
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048
ALLOWED_PORTS = {None, 80, 443, 8080, 8443}
_CONTROL = re.compile(r"[\x00-\x20\x7f]")


def normalize_url(raw: str) -> str:
    """Validate user input and return an http(s) URL. Raises ValueError with a safe message."""
    if not isinstance(raw, str):
        raise ValueError("URL must be text")
    value = raw.strip()
    if not value:
        raise ValueError("URL is empty")
    if len(value) > MAX_URL_LENGTH:
        raise ValueError("URL is too long")
    if _CONTROL.search(value):
        raise ValueError("URL contains whitespace or control characters")
    if "://" not in value:
        value = "https://" + value

    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https URLs can be scanned")
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("URL has an invalid port")
    if not host or len(host) > 253:
        raise ValueError("URL has no valid host")
    if port not in ALLOWED_PORTS:
        raise ValueError("Port is not allowed")
    return value
