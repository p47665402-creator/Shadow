"""Cybersecurity AI assistant.

Rule-based knowledge base always available offline; optional Mistral LLM enrichment
when MISTRAL_API_KEY is configured. Focused on explanation, remediation and defensive guidance.
"""
import httpx

from ..config import settings

SYSTEM_PROMPT = (
    "You are SHADOW X Assistant, a cybersecurity expert embedded in an authorized pentest platform. "
    "You only help with defensive analysis, vulnerability explanation and remediation on systems the user "
    "is authorized to test. Refuse offensive requests against third parties. Be technical, concise, and "
    "answer in the language of the question."
)

KNOWLEDGE_BASE: list[tuple[tuple[str, ...], str]] = [
    (("owasp", "top 10", "top10"),
     "OWASP Top 10 (2021): A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection (incl. XSS), "
     "A04 Insecure Design, A05 Security Misconfiguration, A06 Vulnerable Components, A07 Authentication Failures, "
     "A08 Integrity Failures, A09 Logging/Monitoring Failures, A10 SSRF. Test A01 by varying IDs/roles, A03 with "
     "non-destructive payload detection, A05 via header/TLS/path review (the Web Scanner automates part of it)."),
    (("cve", "cvss", "severity", "gravité"),
     "CVSS v3.1 scores map to severity: 0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10 Critical. "
     "A CVE is a published vulnerability identifier; NVD publishes scores and references. Prioritize Critical/High "
     "with known exploitation (CISA KEV) first. Use the Vulnerability Analyzer to match your detected technologies "
     "against the built-in CVE knowledge base, and the NVD enrichment for live lookups."),
    (("nmap", "port", "scan réseau", "network"),
     "nmap -sV -Pn -p <ports> <target> performs service/version detection. SHADOW X uses a bounded connect-scan "
     "by default (top common ports, thread-limited) and delegates to nmap when installed. Always restrict to "
     "authorized CIDRs, slow down with --max-rate if the target is fragile, and document the scan window."),
    (("nikto", "web scan"),
     "nikto -h <target> checks web server misconfigurations and dangerous files. SHADOW X's Web Scanner covers the "
     "headers/cookies/exposed-paths portion passively with GET requests only."),
    (("testssl", "tls", "ssl", "https", "certificat"),
     "testssl.sh -U <host> checks protocols, ciphers and certificate chain. SHADOW X's TLS module inspects the "
     "negotiated protocol, certificate dates, issuer and SANs, and flags expiry, self-signing and TLS 1.0/1.1."),
    (("hydra", "brute force", "fuzz", "injection", "exploit", "attaque"),
     "SHADOW X deliberately excludes brute force, exploitation and destructive attacks. Use isolated lab VMs "
     "(DVWA, VulnHub, HackTheBox) for offensive practice; this platform focuses on authorized reconnaissance, "
     "misconfiguration analysis, CVE correlation and remediation reporting."),
    (("rapport", "report", "pdf"),
     "Reports contain: executive summary, scope (whitelisted targets), methodology per module, findings ranked by "
     "severity with CVSS, evidence (non-sensitive), and a remediation plan ordered by risk. Generate them from the "
     "Reports page as PDF, JSON or CSV."),
    (("mot de passe", "password", "hash"),
     "For storage use Argon2id, scrypt or PBKDF2 with unique salts - never MD5/SHA-1/plain. NIST SP 800-63B: "
     "length >= 12, screen against breach lists, no composition rules forcing symbols, no calendar rotation; MFA "
     "everywhere. The Password Security Lab demonstrates these points with entropy and hash comparisons."),
    (("header", "en-tête", "csp", "hsts"),
     "Key hardening headers: Strict-Transport-Security (force HTTPS), Content-Security-Policy (anti-XSS), "
     "X-Content-Type-Options: nosniff, X-Frame-Options/frame-ancestors (anti-clickjacking), Referrer-Policy, "
     "Permissions-Policy. The Web Scanner reports each missing header with a ready-to-apply value."),
    (("ssrf", "injection sql", "xss", "csrf"),
     "SSRF: restrict outbound requests server-side, allowlist destinations, block link-local metadata IPs. "
     "SQL injection: parameterized queries and ORM, least-privilege DB accounts. XSS: output encoding + CSP. "
     "CSRF: SameSite cookies + per-session tokens. SHADOW X detects the misconfigurations that amplify these "
     "classes but does not exploit them."),
]

TOOL_GLOSSARY = {
    "nmap": "Host/port/service discovery. Manual: nmap -sV -sC -p- <authorized-target>.",
    "whatweb": "Web technology fingerprinting. Manual: whatweb -v <url>.",
    "nikto": "Web server misconfiguration scanner. Manual: nikto -h <url>.",
    "testssl": "TLS configuration auditing. Manual: testssl.sh -U <host>.",
    "dnsrecon": "DNS enumeration. Manual: dnsrecon -d <domain> -t std.",
    "theharvester": "OSINT harvesting of emails/subdomains. Manual: theHarvester -d <domain> -b crtsh.",
}


def answer(question: str, context: str = "") -> dict:
    q = question.lower()
    matched = [text for keys, text in KNOWLEDGE_BASE if any(k in q for k in keys)]
    tools = [f"{name}: {desc}" for name, desc in TOOL_GLOSSARY.items() if name in q]
    local_answer = ""
    if tools:
        local_answer = "Tool notes:\n" + "\n".join(tools)
    elif matched:
        local_answer = " ".join(matched[:2])

    if settings.MISTRAL_API_KEY:
        llm = _ask_mistral(question, context)
        if llm:
            return {"source": "mistral-llm", "answer": llm}
    if local_answer:
        return {"source": "knowledge-base", "answer": local_answer}
    return {
        "source": "knowledge-base",
        "answer": (
            "No direct match in the offline knowledge base. Ask about: OWASP Top 10, CVE/CVSS, security headers, "
            "TLS/SSL, password storage, network scanning, OSINT methodology, report structure, or tools "
            "(nmap, nikto, whatweb, testssl). Configure MISTRAL_API_KEY to enable full LLM answers."
        ),
    }


def _ask_mistral(question: str, context: str) -> str | None:
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    if context:
        messages.append({"role": "system", "content": f"Scan context from SHADOW X (JSON excerpt): {context[:4000]}"})
    messages.append({"role": "user", "content": question})
    try:
        resp = httpx.post(
            settings.MISTRAL_API_URL,
            headers={"Authorization": f"Bearer {settings.MISTRAL_API_KEY}"},
            json={"model": settings.MISTRAL_MODEL, "messages": messages, "max_tokens": 1024},
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return None
