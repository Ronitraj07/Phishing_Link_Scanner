"""Reputation lookups. Passive only: nothing is submitted for analysis.

Each check is skipped (info) when its key is missing, and never fails the scan on a network error."""
import base64
import os
import threading
import time

import requests

from models import Evidence, info, passed

_feed = {"urls": set(), "at": 0.0}
_feed_lock = threading.Lock()
FEED_TTL = 6 * 3600


def check_openphish(url: str) -> Evidence:
    label = "OpenPhish feed"
    with _feed_lock:
        if time.time() - _feed["at"] > FEED_TTL:
            try:
                r = requests.get("https://openphish.com/feed.txt", timeout=8)
                if r.ok:
                    _feed["urls"] = {line.strip() for line in r.text.splitlines() if line.strip()}
                    _feed["at"] = time.time()
            except requests.RequestException:
                pass
        loaded = _feed["at"] > 0
        hit = url in _feed["urls"]
    if not loaded:
        return info("rep_openphish", label, "Feed unavailable right now.")
    if hit:
        return Evidence("rep_openphish", label, "fail", 70, "This exact URL is listed in the OpenPhish community feed.")
    return passed("rep_openphish", label, "Not listed in the OpenPhish community feed (exact-URL match).")


def check_urlhaus(url: str) -> Evidence:
    label = "URLhaus"
    headers = {}
    key = os.getenv("URLHAUS_AUTH_KEY")
    if key:
        headers["Auth-Key"] = key
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=headers, timeout=8)
    except requests.RequestException:
        return info("rep_urlhaus", label, "Lookup failed or timed out.")
    if r.status_code in (401, 403):
        return info("rep_urlhaus", label, "Skipped: URLhaus requires an Auth-Key (set URLHAUS_AUTH_KEY).")
    try:
        data = r.json()
    except ValueError:
        return info("rep_urlhaus", label, "Unexpected response from URLhaus.")
    if data.get("query_status") == "ok":
        return Evidence("rep_urlhaus", label, "fail", 60, f"Listed in URLhaus (status: {data.get('url_status', 'unknown')}).")
    return passed("rep_urlhaus", label, "Not listed in URLhaus.")


def check_safe_browsing(url: str) -> Evidence:
    label = "Google Safe Browsing"
    key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return info("rep_gsb", label, "Skipped: no API key configured.")
    body = {
        "client": {"clientId": "secscan", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": key}, json=body, timeout=8)
        r.raise_for_status()
        matches = r.json().get("matches")
    except (requests.RequestException, ValueError):
        return info("rep_gsb", label, "Lookup failed or timed out.")
    if matches:
        return Evidence("rep_gsb", label, "fail", 70, f"Flagged as {matches[0].get('threatType', 'a threat')}.")
    return passed("rep_gsb", label, "No match in Safe Browsing lists.")


def check_virustotal(url: str) -> Evidence:
    label = "VirusTotal"
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return info("rep_vt", label, "Skipped: no API key configured.")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers={"x-apikey": key}, timeout=8)
    except requests.RequestException:
        return info("rep_vt", label, "Lookup failed or timed out.")
    if r.status_code == 404:
        return info("rep_vt", label, "No existing report. The engine only reads reports and never submits URLs.")
    if not r.ok:
        return info("rep_vt", label, f"VirusTotal returned HTTP {r.status_code} (quota or key issue).")
    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    bad = int(stats.get("malicious", 0))
    if bad >= 3:
        return Evidence("rep_vt", label, "fail", 50, f"{bad} vendors flag this URL as malicious.")
    if bad >= 1:
        return Evidence("rep_vt", label, "warn", 15, f"{bad} vendor(s) flag this URL. Low counts are sometimes false positives.")
    return passed("rep_vt", label, "No vendor flags this URL in its latest report.")


def all_checks(url: str) -> list:
    return [check_openphish(url), check_urlhaus(url), check_safe_browsing(url), check_virustotal(url)]
