from datetime import datetime, timezone

import requests

from models import Evidence, info, passed


def check_domain_age(domain: str) -> Evidence:
    """Domain age via RDAP. Unknown is reported as info, never as a failure."""
    label = "Domain age"
    try:
        resp = requests.get(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"}, timeout=6)
    except requests.RequestException:
        return info("domain_age", label, "RDAP lookup timed out or failed.")
    if resp.status_code != 200:
        return info("domain_age", label, f"No RDAP record available (HTTP {resp.status_code}).")
    try:
        events = resp.json().get("events", [])
        reg = next(e["eventDate"] for e in events if e.get("eventAction") == "registration")
        created = datetime.fromisoformat(reg.replace("Z", "+00:00"))
    except (StopIteration, KeyError, ValueError):
        return info("domain_age", label, "RDAP record has no registration date.")
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    days = (datetime.now(timezone.utc) - created).days
    if days < 30:
        return Evidence("domain_age", label, "fail", 30, f"Registered {days} day(s) ago. Newly registered domains are heavily used for phishing.")
    if days < 180:
        return Evidence("domain_age", label, "warn", 12, f"Registered {days} days ago.")
    return passed("domain_age", label, f"Registered {days // 365} year(s) and {days % 365} day(s) ago.")
