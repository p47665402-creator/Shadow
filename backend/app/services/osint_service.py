"""OSINT module: passive correlation of public information about an authorized domain."""
from .cve_map import enrich_with_nvd
from .dns_recon import discover_subdomains, dns_records, normalize
from .http_scan import scan_web
from .tls_scan import scan_tls
from .whois_scan import whois_lookup


def osint_domain(domain: str, include_crtsh: bool = True) -> dict:
    domain = normalize(domain)
    result: dict = {
        "domain": domain,
        "dns": dns_records(domain),
        "whois": whois_lookup(domain),
        "web": _safe(lambda: scan_web(f"https://{domain}")),
        "tls": _safe(lambda: scan_tls(domain)),
        "subdomains": discover_subdomains(domain),
    }
    if include_crtsh:
        result["certificate_transparency"] = _crtsh_subdomains(domain)
    result["correlations"] = _correlate(result)
    return result


def _safe(fn):
    try:
        return fn()
    except Exception as exc:  # keep OSINT aggregation resilient
        return {"error": f"{type(exc).__name__}: {exc}"}


def _crtsh_subdomains(domain: str) -> dict:
    import httpx

    try:
        resp = httpx.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=15,
        )
        resp.raise_for_status()
        names: set[str] = set()
        for entry in resp.json()[:500]:
            for name in (entry.get("name_value") or "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and name != domain:
                    names.add(name)
        return {"source": "crt.sh", "subdomains": sorted(names)[:200]}
    except Exception as exc:
        return {"source": "crt.sh", "error": f"{type(exc).__name__}: {exc}", "subdomains": []}


def _correlate(result: dict) -> list[str]:
    correlations: list[str] = []
    whois_fields = (result.get("whois") or {}).get("fields", {})
    for key, values in whois_fields.items():
        if any(word in key.lower() for word in ("name server", "nserver")) and values:
            correlations.append(f"Nameservers ({', '.join(values[:4])}) indicate DNS hosting: verify DNSSEC and registrar lock.")
    tls = result.get("tls") or {}
    if tls.get("days_until_expiry") is not None:
        correlations.append(f"TLS certificate expires in {tls['days_until_expiry']} days (source: live scan).")
    web = result.get("web") or {}
    techs = web.get("technologies") or []
    if techs:
        correlations.append(f"Publicly fingerprinted technologies: {', '.join(techs)}. Check them against known CVEs in the Vulnerability Analyzer.")
    sub_names = [s["subdomain"] for s in (result.get("subdomains") or {}).get("found", [])]
    ct = result.get("certificate_transparency") or {}
    if ct.get("subdomains"):
        sub_names = sorted(set(sub_names) | set(ct["subdomains"]))
    if sub_names:
        correlations.append(f"{len(sub_names)} sub-scope hosts discovered (DNS + certificate transparency); add in-scope ones to the target whitelist before testing.")
    return correlations
