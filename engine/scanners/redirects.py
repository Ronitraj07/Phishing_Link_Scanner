from urllib.parse import urlsplit

from models import Evidence, info, passed
from scanners.lexical import registrable_domain


def evidence_from_chain(result: dict, original: str) -> list:
    chain = result["chain"]
    hops = max(0, len(chain) - 1)
    ev = []

    if result["blocked"]:
        ev.append(Evidence("redirects", "Redirect chain", "fail", 20, f"Stopped for safety: {result['blocked']}. The engine will not contact private or internal addresses."))
        return ev
    if result["error"] and not chain:
        return [info("redirects", "Redirect chain", result["error"])]

    path = " -> ".join(f"{h['url']} [{h['status']}]" for h in chain)
    if result["loop"] or result["truncated"]:
        ev.append(Evidence("redirects", "Redirect chain", "fail", 15, f"Loop or more than 5 redirects. {path}"))
    elif hops > 3:
        ev.append(Evidence("redirects", "Redirect chain", "warn", 10, f"{hops} redirects. {path}"))
    elif hops == 0:
        ev.append(passed("redirects", "Redirect chain", "No redirects."))
    else:
        ev.append(passed("redirects", "Redirect chain", f"{hops} redirect(s). {path}"))

    start = registrable_domain(urlsplit(original).hostname or "")
    end = registrable_domain(urlsplit(result["final_url"]).hostname or "")
    if hops and start != end:
        ev.append(Evidence("redirect_domain", "Final destination", "warn", 8, f"Link starts on {start} but ends on {end}."))
    return ev
