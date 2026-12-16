"""Web security scanner: security headers, cookies, technology fingerprint, exposed files.

Non-destructive by design: GET requests only, response bodies truncated, no fuzzing payloads.
"""
import re
import ssl
from urllib.parse import urlparse

import httpx

from ..config import settings

SECURITY_HEADERS = [
    ("strict-transport-security", "high", 7.4,
     "HSTS forces browsers to use HTTPS, preventing SSL-stripping downgrade attacks.",
     "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"),
    ("content-security-policy", "high", 7.1,
     "CSP mitigates XSS and content-injection by restricting resource origins.",
     "Add a Content-Security-Policy, starting with report-only mode, e.g. default-src 'self'."),
    ("x-content-type-options", "low", 3.1,
     "Prevents MIME-sniffing, which can turn uploaded content into executable scripts.",
     "Add: X-Content-Type-Options: nosniff"),
    ("x-frame-options", "medium", 5.4,
     "Framing protections mitigate clickjacking.",
     "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'none')."),
    ("referrer-policy", "low", 2.7,
     "Limits leakage of URLs (which may contain tokens) to third parties.",
     "Add: Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "info", 0.0,
     "Restricts browser feature access (camera, geolocation...) to origins that need it.",
     "Add a Permissions-Policy header listing only required features."),
]

TECH_SIGNATURES = [
    ("wordpress", r"wp-content|wp-includes", "cms"),
    ("drupal", r"drupal|sites/default/files", "cms"),
    ("joomla", r"joomla|/media/jui/", "cms"),
    ("react", r"__NEXT_DATA__|react-dom", "framework"),
    ("next.js", r"__NEXT_DATA__|/_next/static", "framework"),
    ("vue", r"data-v-[0-9a-f]+|vue\.runtime", "framework"),
    ("jquery", r"jquery[.\-/]?([0-9.]+)?", "library"),
    ("bootstrap", r"bootstrap[.\-/]?([0-9.]+)?", "library"),
    ("php", r"\.php\b", "language"),
    ("asp.net", r"asp\.net|__VIEWSTATE|\.aspx", "language"),
    ("django", r"csrfmiddlewaretoken", "framework"),
    ("laravel", r"laravel_session|XSRF-TOKEN", "framework"),
    ("nginx", None, "server"),
    ("apache", None, "server"),
]

EXPOSED_PATHS = [
    ("/robots.txt", 10000, "Public robots.txt (review Disallow entries for hidden paths)."),
    ("/.env", 5000, "Exposed .env file: contains configuration and potentially secrets."),
    ("/.git/HEAD", 200, "Exposed .git repository: source code and history may be downloadable."),
    ("/server-status", 500, "Apache server-status page reveals requests and clients."),
    ("/phpinfo.php", 20000, "phpinfo() page exposes configuration, paths and environment."),
    ("/admin/", 5000, "Administrative interface reachable without obfuscation (verify authentication)."),
    ("/wp-login.php", 5000, "WordPress login page (verify rate limiting and 2FA)."),
    ("/.DS_Store", 1000, "macOS .DS_Store leaks directory listings."),
    ("/backup.zip", 500, "Potential backup archive publicly reachable."),
    ("/actuator/health", 2000, "Spring Boot actuator endpoint (restrict in production)."),
]

MAX_BODY_BYTES = 100_000


def _client() -> httpx.Client:
    return httpx.Client(
        timeout=settings.SCAN_TIMEOUT_SECONDS,
        follow_redirects=True,
        verify=False,
        headers={"User-Agent": "SHADOWX-Scanner/1.0 (authorized security audit)"},
    )


def scan_web(target: str) -> dict:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    base = f"{parsed.scheme or 'https'}://{parsed.netloc or parsed.path}"
    result: dict = {"base_url": base, "reachable": False}
    findings: list[dict] = []
    with _client() as client:
        try:
            resp = client.get(base)
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
            return result
        result["reachable"] = True
        result["status_code"] = resp.status_code
        result["redirected_to"] = str(resp.url) if str(resp.url) != base else None
        headers = {k.lower(): v for k, v in resp.headers.items()}
        result["headers"] = dict(list(headers.items())[:40])
        body = resp.text[:MAX_BODY_BYTES]

        for name, severity, cvss, why, fix in SECURITY_HEADERS:
            if name not in headers:
                findings.append({
                    "title": f"Missing security header: {name}",
                    "severity": severity, "cvss": cvss,
                    "description": why, "evidence": f"Response from {base} has no '{name}' header.",
                    "recommendation": fix,
                })

        cookies = resp.headers.get_list("set-cookie")
        cookie_report = []
        for cookie in cookies:
            flags = {
                "secure": "secure" in cookie.lower(),
                "httponly": "httponly" in cookie.lower(),
                "samesite": "samesite" in cookie.lower(),
            }
            cookie_name = cookie.split("=", 1)[0].strip()
            cookie_report.append({"name": cookie_name, **flags})
            if not flags["httponly"]:
                findings.append({
                    "title": f"Cookie '{cookie_name}' without HttpOnly",
                    "severity": "medium", "cvss": 5.3,
                    "description": "Without HttpOnly the cookie is readable from JavaScript and can be stolen by XSS.",
                    "evidence": cookie[:200],
                    "recommendation": "Set HttpOnly on session cookies.",
                })
            if not flags["secure"]:
                findings.append({
                    "title": f"Cookie '{cookie_name}' without Secure flag",
                    "severity": "medium", "cvss": 5.3,
                    "description": "The cookie can be transmitted over plaintext HTTP.",
                    "evidence": cookie[:200],
                    "recommendation": "Set the Secure flag and force HTTPS.",
                })
            if not flags["samesite"]:
                findings.append({
                    "title": f"Cookie '{cookie_name}' without SameSite",
                    "severity": "low", "cvss": 3.7,
                    "description": "Without SameSite the cookie may be sent in cross-site requests (CSRF surface).",
                    "evidence": cookie[:200],
                    "recommendation": "Set SameSite=Lax or Strict.",
                })
        result["cookies"] = cookie_report

        result["technologies"] = _fingerprint(headers, body)

        exposed = []
        for path, max_bytes, why in EXPOSED_PATHS:
            try:
                probe = client.get(base + path)
            except (httpx.HTTPError, OSError):
                continue
            if probe.status_code < 400:
                snippet = probe.text[:300]
                is_git_head = path == "/.git/HEAD" and "ref:" not in snippet.lower()
                is_env = path == "/.env" and "=" not in snippet
                if is_git_head or is_env:
                    continue
                exposed.append({"path": path, "status": probe.status_code, "note": why, "snippet": snippet[:200]})
        result["exposed_paths"] = exposed
        for item in exposed:
            if any(k in item["note"].lower() for k in (".env", "git", "phpinfo", "backup", "server-status")):
                severity, cvss = "critical", 9.1
            elif item["path"] == "/admin/":
                severity, cvss = "medium", 5.3
            else:
                severity, cvss = "info", 0.0
            findings.append({
                "title": f"Exposed resource: {item['path']}",
                "severity": severity, "cvss": cvss,
                "description": item["note"],
                "evidence": f"GET {base}{item['path']} -> {item['status']}",
                "recommendation": "Restrict access (server config, authentication) and remove the resource if unintended.",
            })

        server = headers.get("server", "")
        if re.search(r"\d+\.\d+", server):
            findings.append({
                "title": f"Server version disclosed: {server}",
                "severity": "low", "cvss": 0.0,
                "description": "Version banners help attackers match known CVEs.",
                "evidence": f"Server header: {server}",
                "recommendation": "Suppress version disclosure (server_tokens off on nginx, ServerTokens Prod on Apache).",
            })
        if "x-powered-by" in headers:
            findings.append({
                "title": f"Technology disclosed via X-Powered-By: {headers['x-powered-by']}",
                "severity": "info", "cvss": 0.0,
                "description": "Technology fingerprint eases targeted attacks.",
                "evidence": headers["x-powered-by"],
                "recommendation": "Remove the X-Powered-By header.",
            })
    result["findings"] = findings
    return result


def _fingerprint(headers: dict, body: str) -> list[str]:
    found: list[str] = []
    server = headers.get("server", "").lower()
    powered = headers.get("x-powered-by", "").lower()
    haystack = f"{server} {powered} {body.lower()}"
    for name, pattern, _kind in TECH_SIGNATURES:
        if pattern is None:
            if name in server:
                found.append(name)
        elif re.search(pattern, haystack):
            found.append(name)
    return sorted(set(found))
