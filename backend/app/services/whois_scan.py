"""WHOIS lookup via the IANA referral chain (port 43, raw protocol)."""
import socket

from ..config import settings

IANA_WHOIS = "whois.iana.org"


def _whois_query(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=settings.SCAN_TIMEOUT_SECONDS) as sock:
        sock.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 200_000:
                break
    return b"".join(chunks).decode("utf-8", errors="replace")


def whois_lookup(domain: str) -> dict:
    domain = domain.strip().lower().rstrip("/")
    result: dict = {"domain": domain, "server": IANA_WHOIS}
    try:
        response = _whois_query(IANA_WHOIS, domain)
        referral = None
        for line in response.splitlines():
            if line.lower().startswith("refer:"):
                referral = line.split(":", 1)[1].strip()
                break
        if referral:
            result["server"] = referral
            try:
                response = _whois_query(referral, domain)
            except (socket.timeout, OSError) as exc:
                result["referral_error"] = f"{type(exc).__name__}: {exc}"
        result["raw"] = response[:20_000]
        result["fields"] = _extract_fields(response)
    except (socket.timeout, OSError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["fields"] = {}
    return result


INTERESTING_FIELDS = ("registrar", "creation date", "created", "registered", "expiry date", "expiry",
                      "updated date", "name server", "nserver", "status", "registrant country",
                      "registrant organisation", "registrant organization", "dnssec")


def _extract_fields(raw: str) -> dict:
    fields: dict[str, list[str]] = {}
    for line in raw.splitlines():
        line = line.strip()
        if ":" not in line or line.startswith(("%", "#", ">", "NOTICE", "TERMS")):
            continue
        key, _, value = line.partition(":")
        key_l = key.strip().lower()
        if any(key_l.startswith(f) for f in INTERESTING_FIELDS):
            fields.setdefault(key.strip(), [])
            if value.strip() and value.strip() not in fields[key.strip()]:
                fields[key.strip()].append(value.strip())
    return fields
