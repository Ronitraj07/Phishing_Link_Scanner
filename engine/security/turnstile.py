import os

import requests

VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def verify(token, ip):
    """Returns True when Turnstile is satisfied. If it is not required, always True."""
    if os.getenv("REQUIRE_TURNSTILE", "false").lower() != "true":
        return True
    secret = os.getenv("TURNSTILE_SECRET_KEY")
    if not secret or not token:
        return False
    try:
        resp = requests.post(VERIFY_URL, data={"secret": secret, "response": token, "remoteip": ip}, timeout=5)
        return bool(resp.ok and resp.json().get("success"))
    except (requests.RequestException, ValueError):
        return False
