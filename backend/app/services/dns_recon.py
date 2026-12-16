"""DNS reconnaissance: resolution, record lookup, reverse DNS, subdomain discovery via DNS."""
import ipaddress
import socket
from urllib.parse import urlparse

from ..config import settings

try:
    import dns.resolver  # type: ignore

    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

COMMON_SUBDOMAINS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp", "secure",
    "vpn", "m", "shop", "ftp", "mail2", "test", "portal", "ns", "ww1", "host", "support",
    "dev", "web", "bbs", "mx", "email", "cloud", "1", "mail1", "2", "forum", "owa", "www2",
    "gw", "admin", "store", "mx1", "cdn", "api", "staging", "app", "intranet", "git",
]


def _safe_resolve(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, OSError, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})


def resolve_host(hostname: str) -> dict:
    hostname = normalize(hostname)
    ips = _safe_resolve(hostname)
    ipv4 = [ip for ip in ips if ":" not in ip]
    ipv6 = [ip for ip in ips if ":" in ip]
    result = {
        "hostname": hostname,
        "resolvable": bool(ips),
        "ipv4": ipv4,
        "ipv6": ipv6,
    }
    for ip in ipv4[:1]:
        try:
            result["reverse_dns"] = socket.gethostbyaddr(ip)[0]
        except (socket.herror, OSError):
            result["reverse_dns"] = None
    return result


def dns_records(domain: str) -> dict:
    domain = normalize(domain)
    records: dict = {"domain": domain, "dnspython_available": HAS_DNSPYTHON}
    if not HAS_DNSPYTHON:
        records["note"] = "Install dnspython for MX/NS/TXT/SOA lookups; A/AAAA via system resolver only."
        records["a"] = _safe_resolve(domain)
        return records
    resolver = dns.resolver.Resolver()
    resolver.lifetime = settings.SCAN_TIMEOUT_SECONDS
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"):
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype.lower()] = sorted(str(r).rstrip(".") for r in answers)
        except Exception:
            records[rtype.lower()] = []
    return records


def discover_subdomains(domain: str, extra_names: list[str] | None = None) -> dict:
    """Passive subdomain discovery by resolving a dictionary of common names (no brute-force floods)."""
    domain = normalize(domain)
    names = list(dict.fromkeys(COMMON_SUBDOMAINS + [n.strip().lower() for n in (extra_names or []) if n.strip()]))
    found: list[dict] = []
    for name in names:
        fqdn = f"{name}.{domain}"
        ips = _safe_resolve(fqdn)
        if ips:
            found.append({"subdomain": fqdn, "ips": ips})
    return {"domain": domain, "checked": len(names), "found": found}


def normalize(value: str) -> str:
    value = value.strip().lower().rstrip("/")
    if "://" in value:
        value = urlparse(value).hostname or value
    if "/" in value:
        value = value.split("/")[0]
    if value.startswith("www."):
        value = value[4:]
    return value


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
