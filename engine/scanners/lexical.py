"""Lexical and heuristic checks. Pure functions, no network."""
import ipaddress
import re
import unicodedata
from urllib.parse import parse_qs, urlsplit

from models import Evidence, info, passed

BRANDS = {
    "paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "facebook": "facebook.com", "instagram": "instagram.com", "netflix": "netflix.com",
    "github": "github.com", "linkedin": "linkedin.com", "dropbox": "dropbox.com", "whatsapp": "whatsapp.com",
    "twitter": "twitter.com", "coinbase": "coinbase.com", "binance": "binance.com", "outlook": "outlook.com",
    "paytm": "paytm.com", "phonepe": "phonepe.com", "flipkart": "flipkart.com", "fedex": "fedex.com",
    "wellsfargo": "wellsfargo.com", "bankofamerica": "bankofamerica.com", "hdfcbank": "hdfcbank.com",
    "icicibank": "icicibank.com", "steampowered": "steampowered.com", "docusign": "docusign.com",
    "adobe": "adobe.com", "spotify": "spotify.com", "zoom": "zoom.us", "telegram": "telegram.org",
}
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "pw", "click", "zip", "mov", "country", "kim",
    "work", "rest", "support", "buzz", "cyou", "icu", "monster",
}
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "t.ly", "rb.gy", "tiny.cc",
}
KEYWORDS = {"login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "wallet", "password", "suspend", "unlock"}
CRED_PARAMS = {"password", "passwd", "pwd", "token", "otp", "ssn", "card", "cvv"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}
_CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a"})


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1 without a public-suffix list (handles common co.uk style endings)."""
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return host.lower()
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _confusable_normalize(label: str) -> str:
    return label.translate(_CONFUSABLE).replace("rn", "m").replace("vv", "w")


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d{6,10}|0x[0-9a-f]+", host.lower()))


def _scripts(text: str) -> set:
    out = set()
    for ch in text:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return out


def _decode_idna(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.lower().startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def analyze(url: str) -> list:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path_query = (parts.path or "") + "?" + (parts.query or "")
    ev = []

    # URL length
    n = len(url)
    if n > 200:
        ev.append(Evidence("length", "URL length", "fail", 15, f"{n} characters. Very long URLs are often used to hide the real destination."))
    elif n > 100:
        ev.append(Evidence("length", "URL length", "warn", 8, f"{n} characters, longer than typical."))
    else:
        ev.append(passed("length", "URL length", f"{n} characters, within the normal range."))

    # IP host
    if _is_ip_host(host):
        ev.append(Evidence("ip_host", "Host is an IP address", "fail", 35, "The link uses a raw IP address instead of a domain name."))
    else:
        ev.append(passed("ip_host", "Host is an IP address", "The link uses a domain name."))

    # Credentials in the authority part
    if parts.username is not None:
        ev.append(Evidence("userinfo", "Credentials in URL", "fail", 25, "The part before '@' can make a malicious host look like a trusted one."))
    else:
        ev.append(passed("userinfo", "Credentials in URL", "No user info before the host."))

    reg = registrable_domain(host)
    sub_depth = max(0, len(host.split(".")) - len(reg.split(".")))
    if not _is_ip_host(host):
        if sub_depth > 3:
            ev.append(Evidence("subdomains", "Subdomain depth", "fail", 12, f"{sub_depth} subdomain levels. Deep chains can bury a brand name before the real domain."))
        elif sub_depth == 3:
            ev.append(Evidence("subdomains", "Subdomain depth", "warn", 6, "3 subdomain levels."))
        else:
            ev.append(passed("subdomains", "Subdomain depth", f"{sub_depth} subdomain level(s)."))

    # Punycode and homographs
    decoded = _decode_idna(host)
    scripts = _scripts(decoded)
    non_ascii = any(ord(c) > 127 for c in decoded)
    if len(scripts) > 1 and non_ascii:
        ev.append(Evidence("punycode", "Punycode / homograph", "fail", 30, f"Host '{decoded}' mixes scripts ({', '.join(sorted(scripts))}), a common look-alike trick."))
    elif host.startswith("xn--") or ".xn--" in host or non_ascii:
        ev.append(Evidence("punycode", "Punycode / homograph", "warn", 12, f"Internationalised host ('{decoded}'). Check that it is the site you expect."))
    else:
        ev.append(passed("punycode", "Punycode / homograph", "Host is plain ASCII."))

    # Brand impersonation
    name = reg.split(".")[0]
    typo = None
    in_host = None
    for brand, canon in BRANDS.items():
        if reg == canon or host.endswith("." + canon):
            continue
        if _confusable_normalize(name) == brand and name != brand:
            typo = (brand, "swaps characters for look-alikes")
            break
        if len(brand) >= 5 and levenshtein(name, brand) == 1:
            typo = (brand, "is one character away")
            break
        if len(brand) >= 4 and brand in host.replace("-", "") and in_host is None:
            in_host = brand
    if typo:
        ev.append(Evidence("typosquat", "Brand look-alike", "fail", 35, f"'{name}' {typo[1]} from '{typo[0]}' ({BRANDS[typo[0]]})."))
    else:
        ev.append(passed("typosquat", "Brand look-alike", "Domain is not a near-match for the tracked brands."))
    if in_host and not typo:
        ev.append(Evidence("brand_host", "Brand name in host", "fail", 25, f"Host contains '{in_host}' but the real domain is '{reg}', not {BRANDS[in_host]}."))
    else:
        ev.append(passed("brand_host", "Brand name in host", "No brand name is embedded in an unrelated domain."))

    # TLD and shorteners
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        ev.append(Evidence("tld", "Top-level domain", "warn", 12, f".{tld} is frequently abused. This is a heuristic, many sites on it are fine."))
    else:
        ev.append(passed("tld", "Top-level domain", f".{tld or 'n/a'} is not on the abused-TLD list."))
    if reg in SHORTENERS:
        ev.append(Evidence("shortener", "URL shortener", "warn", 10, f"{reg} hides the real destination. The redirect check below unwinds it."))
    else:
        ev.append(passed("shortener", "URL shortener", "Not a known shortener."))

    # Transport and structure
    if parts.scheme == "https":
        ev.append(passed("https", "Uses HTTPS", "Traffic to this link is encrypted. HTTPS alone does not make a site trustworthy."))
    else:
        ev.append(Evidence("https", "Uses HTTPS", "fail", 10, "The URL uses plain http, so anything typed would travel unencrypted."))
    hy = host.count("-")
    if hy >= 4:
        ev.append(Evidence("hyphens", "Hyphens in host", "warn", 8, f"{hy} hyphens in the host name."))
    else:
        ev.append(passed("hyphens", "Hyphens in host", f"{hy} hyphen(s)."))

    words = {w for w in KEYWORDS if w in (host + path_query).lower()}
    if len(words) >= 2:
        ev.append(Evidence("keywords", "Credential keywords", "warn", 10, f"Contains {', '.join(sorted(words))}."))
    else:
        ev.append(passed("keywords", "Credential keywords", "Fewer than two credential-style keywords."))

    keys = {k.lower() for k in parse_qs(parts.query).keys()}
    hit = keys & CRED_PARAMS
    if hit:
        ev.append(Evidence("params", "Sensitive query parameters", "fail", 15, f"Query includes {', '.join(sorted(hit))}."))
    else:
        ev.append(passed("params", "Sensitive query parameters", "No credential-like parameters."))
    return ev
