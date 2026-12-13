import socket
import ssl
import time

from models import Evidence, info, passed
from security.ssrf import BlockedTargetError, resolve_public


def check_tls(host: str, port: int = 443) -> Evidence:
    label = "TLS certificate"
    try:
        ip = resolve_public(host, port)[0]
    except BlockedTargetError as exc:
        return info("tls", label, str(exc))
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        msg = (exc.verify_message or str(exc)).lower()
        if "expired" in msg:
            return Evidence("tls", label, "fail", 30, "The certificate has expired.")
        if "hostname" in msg or "ip address mismatch" in msg:
            return Evidence("tls", label, "fail", 25, "The certificate was issued for a different host name.")
        return Evidence("tls", label, "fail", 25, f"Certificate is not trusted: {exc.verify_message}.")
    except (OSError, ssl.SSLError):
        return info("tls", label, "Could not complete a TLS connection (port closed, timeout or handshake error).")

    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    who = issuer.get("organizationName") or issuer.get("commonName") or "unknown issuer"
    if days < 7:
        return Evidence("tls", label, "warn", 5, f"Valid but expires in {days} day(s). Issuer: {who}. {version}.")
    return passed("tls", label, f"Valid for {days} more day(s). Issuer: {who}. {version}.")
