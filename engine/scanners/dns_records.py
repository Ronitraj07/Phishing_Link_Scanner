"""DNS and email-authentication audit (A/AAAA, NS, MX, SPF, DMARC, DKIM, CAA, DNSSEC).

Passive: only DNS lookups, no connection to the target. dnspython is imported lazily so the
scoring logic in evaluate() can be tested without it.
"""
import re
from concurrent.futures import ThreadPoolExecutor

from models import Evidence, info, passed

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2")
LOOKUP_TIMEOUT = 2.0
LOOKUP_LIFETIME = 4.0


def _ev(id, label, status, weight, detail):
    return Evidence(id, label, status, weight, detail)


def _query(resolver, name, rtype):
    """Return (records, status) where status is ok, nodata, nxdomain or error. Never raises."""
    import dns.exception
    import dns.resolver

    try:
        return list(resolver.resolve(name, rtype)), "ok"
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "nodata"
    except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException):
        return [], "error"


def _txt(records):
    out = []
    for r in records:
        out.append("".join(s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s) for s in r.strings))
    return out


def collect(domain: str) -> dict:
    """Fetch everything evaluate() needs. Each lookup is independent and failures are recorded, not raised."""
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = LOOKUP_TIMEOUT
    resolver.lifetime = LOOKUP_LIFETIME

    jobs = {
        "a": (domain, "A"), "aaaa": (domain, "AAAA"), "ns": (domain, "NS"), "mx": (domain, "MX"),
        "txt": (domain, "TXT"), "dmarc": (f"_dmarc.{domain}", "TXT"), "caa": (domain, "CAA"), "ds": (domain, "DS"),
    }
    for sel in DKIM_SELECTORS:
        jobs[f"dkim:{sel}"] = (f"{sel}._domainkey.{domain}", "TXT")

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {k: pool.submit(_query, resolver, n, t) for k, (n, t) in jobs.items()}
        raw = {k: f.result() for k, f in futures.items()}

    def vals(key):
        return [str(r) for r in raw[key][0]]

    data = {
        "domain": domain,
        "a": vals("a"), "aaaa": vals("aaaa"),
        "ns": [str(r).rstrip(".") for r in raw["ns"][0]],
        "mx": [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in raw["mx"][0] if str(r.exchange).rstrip(".")],
        "null_mx": any(not str(r.exchange).rstrip(".") for r in raw["mx"][0]),
        "txt": _txt(raw["txt"][0]), "dmarc": _txt(raw["dmarc"][0]),
        "caa": vals("caa"), "ds": vals("ds"),
        "dkim": [sel for sel in DKIM_SELECTORS if any(t.lower().startswith("v=dkim1") for t in _txt(raw[f"dkim:{sel}"][0]))],
        "nx": raw["a"][1] == "nxdomain" and raw["ns"][1] == "nxdomain",
        "errors": sorted(k for k, (_, st) in raw.items() if st == "error" and not k.startswith("dkim:")),
    }
    return data


def evaluate(d: dict) -> list:
    domain = d["domain"]
    err = set(d.get("errors", []))
    ev = []

    if d.get("nx"):
        return [_ev("dns_resolves", "Domain exists", "fail", 40, f"{domain} does not exist (NXDOMAIN).")]

    has_addr = bool(d["a"] or d["aaaa"])
    has_mail = bool(d["mx"])
    if has_addr:
        ev.append(passed("dns_resolves", "Resolves to an address", f"{len(d['a'])} IPv4 and {len(d['aaaa'])} IPv6 address(es)."))
    elif has_mail:
        ev.append(info("dns_resolves", "Resolves to an address", "No web address, but the domain has mail records."))
    elif not ({"a", "aaaa"} & err):
        ev.append(_ev("dns_resolves", "Resolves to an address", "fail", 30, "No address or mail records were found."))

    if "ns" not in err:
        if len(d["ns"]) >= 2:
            ev.append(passed("dns_ns", "Nameservers", f"{len(d['ns'])} nameservers."))
        else:
            ev.append(_ev("dns_ns", "Nameservers", "warn", 5, f"Only {len(d['ns'])} nameserver(s) found; two or more are recommended."))

    if has_mail:
        ev.append(info("dns_mx", "Mail servers", ", ".join(d["mx"])))
    elif d.get("null_mx"):
        ev.append(info("dns_mx", "Mail servers", "Null MX record (RFC 7505): the domain states that it does not receive email."))
    else:
        ev.append(info("dns_mx", "Mail servers", "No MX records, so the domain does not receive email."))

    if "txt" not in err:
        spf = [t for t in d["txt"] if t.lower().startswith("v=spf1")]
        if len(spf) > 1:
            ev.append(_ev("dns_spf", "SPF", "fail", 10, "More than one SPF record is published, which makes SPF invalid."))
        elif not spf:
            if has_mail:
                ev.append(_ev("dns_spf", "SPF", "warn", 15, "The domain receives mail but publishes no SPF record, so spoofing is easier."))
            else:
                ev.append(info("dns_spf", "SPF", "No SPF record. The domain does not receive mail."))
        else:
            tokens = spf[0].lower().split()
            if "+all" in tokens or "all" in tokens:
                ev.append(_ev("dns_spf", "SPF", "fail", 20, "SPF ends in +all, which lets anyone send as this domain."))
            elif "?all" in tokens:
                ev.append(_ev("dns_spf", "SPF", "warn", 10, "SPF ends in ?all (neutral), so it does not restrict senders."))
            elif "-all" in tokens:
                ev.append(passed("dns_spf", "SPF", "Hard fail (-all) for unlisted senders."))
            elif "~all" in tokens:
                ev.append(_ev("dns_spf", "SPF", "warn", 3, "Soft fail (~all). Acceptable, but -all is stricter."))
            elif any(t.startswith("redirect=") for t in tokens):
                ev.append(passed("dns_spf", "SPF", "Delegates to another SPF record with redirect=."))
            else:
                ev.append(_ev("dns_spf", "SPF", "warn", 5, "SPF has no closing all mechanism."))

    if "dmarc" not in err:
        dmarc = [t for t in d["dmarc"] if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            ev.append(_ev("dns_dmarc", "DMARC", "warn", 20 if has_mail else 5, "No DMARC record, so receivers have no policy for spoofed mail."))
        else:
            m = re.search(r"\bp=(\w+)", dmarc[0].lower())
            policy = m.group(1) if m else ""
            if policy in ("quarantine", "reject"):
                ev.append(passed("dns_dmarc", "DMARC", f"Policy is p={policy}."))
            else:
                ev.append(_ev("dns_dmarc", "DMARC", "warn", 10, "DMARC is published with p=none, which only monitors."))

    if d["dkim"]:
        ev.append(passed("dns_dkim", "DKIM", f"Key found for selector(s): {', '.join(d['dkim'])}."))
    else:
        ev.append(info("dns_dkim", "DKIM", "No key at common selectors. Not conclusive, since selectors can have any name."))

    if "caa" not in err:
        ev.append(passed("dns_caa", "CAA", "Certificate issuance is restricted by CAA.") if d["caa"]
                  else info("dns_caa", "CAA", "No CAA record, so any certificate authority may issue certificates."))

    if "ds" not in err:
        ev.append(passed("dns_dnssec", "DNSSEC", "A DS record is published.") if d["ds"]
                  else _ev("dns_dnssec", "DNSSEC", "warn", 5, "No DS record, so the domain is not DNSSEC-signed."))

    if err:
        ev.append(info("dns_partial", "Partial results", f"Some lookups failed or timed out: {', '.join(sorted(err))}."))
    return ev


def check_dns(url: str) -> list:
    from urllib.parse import urlsplit

    from scanners import lexical
    from security.ssrf import is_public_ip
    from security.validate import normalize_url

    host = urlsplit(normalize_url(url)).hostname or ""
    if is_public_ip(host) or re.fullmatch(r"[\d.:]+", host):
        return [info("dns_ip", "DNS scan skipped", "The target is an IP address, which has no domain records.")]
    return evaluate(collect(lexical.registrable_domain(host)))
