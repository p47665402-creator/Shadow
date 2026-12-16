"""CVE correlation: curated offline dataset mapped to observed technologies, optional NVD enrichment."""
import re

from ..config import settings

# Curated mapping of technology signatures to well-known CVEs (offline knowledge base).
CVE_KB: list[dict] = [
    {
        "match": r"nginx/1\.(1[0-9]|[0-9])\.",
        "product": "nginx (old 1.x branch)",
        "cves": [("CVE-2021-23017", 8.8, "high", "DNS resolver off-by-one allows RCE in nginx resolver."),
                 ("CVE-2019-9511", 7.5, "high", "HTTP/2 Data Dribble denial of service.")],
        "recommendation": "Upgrade nginx to a currently supported release (nginx.org/en/download.html).",
    },
    {
        "match": r"apache/2\.4\.(4[0-9]|49)",
        "product": "Apache HTTP Server 2.4.49/2.4.50",
        "cves": [("CVE-2021-41773", 9.8, "critical", "Path traversal and RCE with mod_cgi enabled."),
                 ("CVE-2021-42013", 9.8, "critical", "Incomplete fix of CVE-2021-41773, same traversal/RCE.")],
        "recommendation": "Upgrade to Apache >= 2.4.51 immediately; review access logs for traversal patterns (/cgi-bin/../../).",
    },
    {
        "match": r"php/[0-6]\.|php/7\.[0-3]",
        "product": "PHP (EOL branch)",
        "cves": [("CVE-2019-11043", 9.8, "critical", "RCE in PHP-FPM when misconfigured under nginx."),
                 ("CVE-2023-3824", 9.1, "critical", "phar buffer overflow leading to RCE.")],
        "recommendation": "Run a supported PHP branch (>= 8.2) and keep patch level current.",
    },
    {
        "match": r"openssh[_-]?([\d.]+)",
        "product": "OpenSSH",
        "cves": [("CVE-2023-38408", 9.8, "critical", "Signal handler race condition in ssh-agent permits RCE.")],
        "recommendation": "Upgrade OpenSSH >= 9.3p2; disable agent forwarding where unused.",
    },
    {
        "match": r"iis/7\.|iis/8\.",
        "product": "Microsoft IIS 7/8",
        "cves": [("CVE-2017-7269", 9.8, "critical", "WebDAV buffer overflow allowing RCE on IIS 6/7.5.")],
        "recommendation": "Move to a supported Windows/IIS version and disable legacy WebDAV.",
    },
    {
        "match": r"tomcat/([0-8]|9\.0\.([0-9]|[1-9]\d?|3[0-1]))\b",
        "product": "Apache Tomcat (old)",
        "cves": [("CVE-2017-12617", 8.1, "high", "JSP upload RCE when readonly=false on the default servlet."),
                 ("CVE-2020-1938", 9.8, "critical", "Ghostcat: AJP connector file read/arbitrary file inclusion.")],
        "recommendation": "Upgrade Tomcat to a current release; disable or secure the AJP connector.",
    },
    {
        "match": r"wordpress",
        "product": "WordPress (fingerprint detected)",
        "cves": [("CVE-2023-2732", 7.2, "high", "SSRF via REST API proxy in affected plugin versions."),
                 ("CVE-2022-3590", 5.3, "medium", "WordPress core SSRF via pingback.")],
        "recommendation": "Keep core, themes and plugins updated; disable XML-RPC pingback if unused; add 2FA for admins.",
    },
    {
        "match": r"jquery[.\-/]?1\.[0-7]",
        "product": "jQuery 1.x (old)",
        "cves": [("CVE-2020-11023", 6.1, "medium", "XSS via <option> injection in jQuery htmlPrefilter."),
                 ("CVE-2019-11358", 6.1, "medium", "Prototype pollution in jQuery.extend.")],
        "recommendation": "Upgrade to jQuery >= 3.7 and audit inline usage of .html() with untrusted input.",
    },
]


def map_tech_to_cves(technologies: list[str], banners: list[str] | None = None) -> list[dict]:
    """Return vulnerability findings deduced from detected technology signatures."""
    haystack = " ".join([*technologies, *(banners or [])]).lower()
    findings: list[dict] = []
    seen: set[str] = set()
    for entry in CVE_KB:
        if not re.search(entry["match"], haystack):
            continue
        for cve, cvss, severity, description in entry["cves"]:
            if cve in seen:
                continue
            seen.add(cve)
            findings.append({
                "title": f"{entry['product']}: known vulnerability {cve}",
                "severity": severity, "cvss": cvss, "cve_ids": cve,
                "description": description,
                "evidence": f"Technology signature matched: {entry['product']}",
                "recommendation": entry["recommendation"],
            })
    return findings


def enrich_with_nvd(keyword: str, limit: int = 5) -> dict:
    """Query the NVD 2.0 API for a keyword; gracefully degrades without network."""
    import httpx

    try:
        resp = httpx.get(
            settings.NVD_API_URL,
            params={"keywordSearch": keyword, "resultsPerPage": limit},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:  # network unavailable, rate limited, etc.
        return {"keyword": keyword, "error": f"NVD lookup unavailable: {type(exc).__name__}: {exc}", "vulnerabilities": []}
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        metrics = cve.get("metrics", {})
        base_score, severity = None, "unknown"
        for vector in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(vector):
                base_score = metrics[vector][0]["cvssData"].get("baseScore")
                severity = metrics[vector][0]["cvssData"].get("baseSeverity", "unknown").upper()
                break
        out.append({
            "id": cve.get("id"),
            "description": (cve.get("descriptions") or [{}])[0].get("value", ""),
            "cvss": base_score,
            "severity": severity,
            "published": cve.get("published"),
        })
    return {"keyword": keyword, "vulnerabilities": out}
