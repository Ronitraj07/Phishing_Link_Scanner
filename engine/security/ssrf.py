"""SSRF guard. Every outbound hop goes through resolve_public() before any request is made.

Known limit: the hostname is resolved here and again by the HTTP library, so a hostile DNS
server could in theory answer differently the second time (DNS rebinding). Run the engine
with no access to internal services, which is the default on Render's free tier.
"""
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import requests

from .validate import normalize_url

MAX_HOPS = 5
TIMEOUT = (3.5, 6)
USER_AGENT = "SecScanBot/0.1 (passive link check; educational)"


class BlockedTargetError(Exception):
    pass


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # is_global is False for private, loopback, link-local (169.254.x.x incl. cloud metadata),
    # carrier-grade NAT, reserved and documentation ranges.
    return ip.is_global and not ip.is_multicast


def resolve_public(host: str, port: int = 443) -> list:
    """Resolve host and return its IPs. Raises BlockedTargetError if ANY address is not public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise BlockedTargetError("Host could not be resolved")
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise BlockedTargetError("Host has no addresses")
    for ip in ips:
        if not is_public_ip(ip):
            raise BlockedTargetError(f"Host resolves to a non-public address ({ip})")
    return ips


def _request(url: str):
    """One request with no automatic redirects. Returns (status, location). Body is never read."""
    headers = {"User-Agent": USER_AGENT}
    for method in ("HEAD", "GET"):
        resp = requests.request(method, url, headers=headers, timeout=TIMEOUT, allow_redirects=False, stream=True)
        try:
            if method == "HEAD" and resp.status_code in (403, 405, 501):
                continue
            return resp.status_code, resp.headers.get("Location")
        finally:
            resp.close()
    return resp.status_code, None


def safe_follow(url: str, max_hops: int = MAX_HOPS) -> dict:
    """Follow redirects manually, re-validating every hop. Never raises."""
    chain = []
    seen = set()
    current = url
    result = {"chain": chain, "final_url": url, "blocked": None, "error": None, "loop": False, "truncated": False}

    for _ in range(max_hops + 1):
        if current in seen:
            result["loop"] = True
            break
        seen.add(current)
        try:
            current = normalize_url(current)
            parts = urlsplit(current)
            port = parts.port or (443 if parts.scheme == "https" else 80)
            ips = resolve_public(parts.hostname, port)
        except (ValueError, BlockedTargetError) as exc:
            result["blocked"] = str(exc)
            break
        try:
            status, location = _request(current)
        except requests.RequestException:
            result["error"] = "Request failed or timed out"
            chain.append({"url": current, "status": None, "ip": ips[0]})
            break
        chain.append({"url": current, "status": status, "ip": ips[0]})
        result["final_url"] = current
        if status in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            if len(chain) > max_hops:
                result["truncated"] = True
                break
            continue
        break
    else:
        result["truncated"] = True
    return result
