"""TLS/SSL analysis: certificate metadata, expiry, protocol versions."""
import socket
import ssl
from datetime import datetime, timezone

from ..config import settings


def _parse_cert_time(asn1_bytes: bytes) -> datetime | None:
    try:
        from cryptography import x509  # type: ignore

        return x509.load_der_x509_certificate(asn1_bytes).not_valid_after_utc
    except ImportError:
        pass
    # stdlib fallback: ssl.cert_time_to_seconds on the dict from getpeercert
    return None


def scan_tls(host: str, port: int = 443) -> dict:
    host = host.strip().lower().rstrip("/")
    result: dict = {"host": host, "port": port, "has_tls": False}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we analyze possibly misconfigured lab targets
    protocols = ["TLSv1.3", "TLSv1.2"]
    try:
        with socket.create_connection((host, port), timeout=settings.SCAN_TIMEOUT_SECONDS) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result["has_tls"] = True
                result["protocol"] = tls.version()
                cert = tls.getpeercert(binary_form=True)
                if cert:
                    result["certificate"] = _describe_cert(cert)
    except (ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    findings: list[dict] = []
    cert_info = result.get("certificate") or {}
    not_after = cert_info.get("not_after")
    if not_after:
        expiry = datetime.fromisoformat(not_after)
        days_left = (expiry - datetime.now(timezone.utc)).days
        result["days_until_expiry"] = days_left
        if days_left < 0:
            findings.append({
                "title": "Expired TLS certificate",
                "severity": "high", "cvss": 7.4,
                "description": f"The TLS certificate for {host} expired on {not_after}. Clients see warnings and may be trained to ignore them, enabling MITM.",
                "evidence": f"notAfter={not_after}",
                "recommendation": "Renew the certificate immediately (ACME/Let's Encrypt automation recommended).",
            })
        elif days_left < 15:
            findings.append({
                "title": "TLS certificate expiring soon",
                "severity": "low", "cvss": 3.1,
                "description": f"Certificate expires in {days_left} days.",
                "evidence": f"notAfter={not_after}",
                "recommendation": "Automate renewal to avoid an expiry outage.",
            })
    if result.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append({
            "title": f"Outdated TLS protocol negotiated ({result['protocol']})",
            "severity": "high", "cvss": 7.4,
            "description": "TLS 1.0/1.1 and SSLv3 are deprecated (RFC 8996) and vulnerable to downgrade attacks (POODLE, BEAST).",
            "evidence": f"negotiated protocol: {result['protocol']}",
            "recommendation": "Serve TLS 1.2 minimum, prefer TLS 1.3; disable older protocols in the server configuration.",
        })
    if cert_info.get("self_signed"):
        findings.append({
            "title": "Self-signed certificate",
            "severity": "medium", "cvss": 5.3,
            "description": "The endpoint presents a self-signed certificate, which cannot be publicly validated.",
            "evidence": f"issuer={cert_info.get('issuer')}",
            "recommendation": "Use a certificate from a trusted CA for anything beyond isolated lab use.",
        })
    result["findings"] = findings
    return result


def _describe_cert(der: bytes) -> dict:
    info: dict = {}
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.primitives import hashes  # noqa: F401

        cert = x509.load_der_x509_certificate(der)
        info["subject"] = cert.subject.rfc4514_string()
        info["issuer"] = cert.issuer.rfc4514_string()
        info["not_after"] = cert.not_valid_after_utc.isoformat()
        info["not_before"] = cert.not_valid_before_utc.isoformat()
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            info["sans"] = san.get_values_for_type(x509.DNSName)[:50]
        except x509.ExtensionNotFound:
            info["sans"] = []
        info["self_signed"] = info["subject"] == info["issuer"]
        return info
    except ImportError:
        pass
    try:
        import os
        import tempfile

        # stdlib decode via PEM round-trip
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        try:
            decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
            info["subject"] = _name_to_str(decoded.get("subject"))
            info["issuer"] = _name_to_str(decoded.get("issuer"))
            not_after = decoded.get("notAfter")
            if not_after:
                dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                info["not_after"] = dt.isoformat()
            info["not_before"] = decoded.get("notBefore")
            info["sans"] = [v for kind, v in decoded.get("subjectAltName", []) if kind == "DNS"][:50]
            info["self_signed"] = info.get("subject") == info.get("issuer")
        finally:
            os.unlink(path)
    except Exception:
        info["decode_error"] = "certificate details unavailable (install 'cryptography' for full parsing)"
    return info


def _name_to_str(name) -> str:
    if not name:
        return ""
    return ", ".join(f"{k}={v}" for rdn in name for k, v in rdn)
