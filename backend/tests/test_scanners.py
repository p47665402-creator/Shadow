"""Scanner unit tests (no network): DNS normalization, CVE mapping, port scan on loopback, report pipeline."""


def test_normalize_target():
    from app.services.dns_recon import normalize

    assert normalize("https://WWW.Example.com/path/") == "example.com"
    assert normalize("sub.example.com") == "sub.example.com"


def test_is_ip():
    from app.services.dns_recon import is_ip

    assert is_ip("127.0.0.1")
    assert is_ip("::1")
    assert not is_ip("example.com")


def test_cve_mapping_apache():
    from app.services.cve_map import map_tech_to_cves

    findings = map_tech_to_cves([], ["Apache/2.4.49 (Unix)"])
    cves = {f["cve_ids"] for f in findings}
    assert "CVE-2021-41773" in cves
    critical = [f for f in findings if f["severity"] == "critical"]
    assert critical


def test_cve_mapping_nginx_and_jquery():
    from app.services.cve_map import map_tech_to_cves

    findings = map_tech_to_cves(["jquery", "nginx"], ["nginx/1.16.1", "jquery/1.12.4"])
    cves = {f["cve_ids"] for f in findings}
    assert "CVE-2019-9511" in cves
    assert "CVE-2019-11358" in cves


def test_cve_mapping_no_false_positives():
    from app.services.cve_map import map_tech_to_cves

    assert map_tech_to_cves([], ["nginx/1.25.4"]) == []


def test_loopback_port_scan():
    import socket
    import threading

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(1)
    threading.Thread(target=server.accept, daemon=True).start()

    from app.services.port_scan import scan_ports

    result = scan_ports("127.0.0.1", [port, 65530])
    open_ports = [e["port"] for e in result["open_ports"]]
    assert port in open_ports
    assert 65530 not in open_ports
    server.close()


def test_report_pipeline(tmp_path):
    from app.services import report as report_service
    from app.services.password_lab import batch_check  # noqa: F401

    class FakeTarget:
        kind, value, note = "domain", "example.com", "demo"

    class FakeProject:
        id, name, client, targets, authorization_ref = 1, "Unit Test", "ACME", [FakeTarget()], "AUTH-1"

    data = {
        "project": FakeProject(),
        "scans": [],
        "findings": [],
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "generated_at": "2025-01-01T00:00:00+00:00",
    }
    pdf = report_service.generate_pdf(data)
    assert pdf[:4] == b"%PDF"
    import json

    payload = json.loads(report_service.generate_json(data))
    assert payload["project"]["name"] == "Unit Test"
    assert b"severity" in report_service.generate_csv(data)


def test_assistant_knowledge_base():
    from app.services.assistant import answer

    out = answer("How do I fix missing security headers?")
    assert out["answer"]
    assert "Content-Security-Policy" in out["answer"] or "HSTS" in out["answer"]


def test_web_fingerprint():
    from app.services.http_scan import _fingerprint

    headers = {"server": "nginx/1.24.0", "x-powered-by": "PHP/8.1"}
    body = "wp-content/themes twentytwentyfour"
    techs = _fingerprint(headers, body)
    assert "nginx" in techs
    assert "wordpress" in techs
