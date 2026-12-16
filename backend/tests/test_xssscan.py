"""XSS Hunter tests: context analysis, escaping detection, live scan on a local vulnerable server."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

from xssscan import assess, reflection_contexts, surviving_chars

TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "xssscan.py")

PAGES = {
    "/unescaped": lambda q: f"<html><body><p>Hello {q.get('name', [''])[0]}</p></body></html>",
    "/escaped": lambda q: f"<html><body><p>Hello {q.get('name', [''])[0].replace('<', '&lt;').replace('>', '&gt;').replace(chr(34), '&quot;')}</p></body></html>",
    "/attr": lambda q: f"<html><body><input value={q.get('q', [''])[0]}></body></html>",
    "/script": lambda q: f"<html><head><script>var name = '{q.get('name', [''])[0]}';</script></head><body></body></html>",
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        page = PAGES.get(parsed.path)
        if page is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        body = page(parse_qs(parsed.query, keep_blank_values=True)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _server():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_context_detection_html():
    body = "<p>before sxABC123 after</p>"
    ctx = reflection_contexts(body, "sxABC123")
    assert ctx and ctx[0]["context"] == "html"


def test_context_detection_script():
    body = "<script>var a = 'sxABC123';</script>"
    ctx = reflection_contexts(body, "sxABC123")
    assert ctx[0]["context"] == "javascript"


def test_context_detection_attribute():
    body = '<input value="sxABC123">'
    ctx = reflection_contexts(body, "sxABC123")
    assert ctx[0]["context"] == "attribute" and ctx[0]["quote"] == '"'


def test_surviving_chars():
    body = "sxABC123\"'><>(){}"
    assert set(surviving_chars(body, "sxABC123", "\"'><>(){}")) == set("\"'><>(){}")
    escaped = "sxABC123&quot;&gt;"
    assert surviving_chars(escaped, "sxABC123", "\"'><>") == ""


def test_assess_flags_html_breakout():
    findings = assess("<p>Hi sxABC123\"'><> bye</p>", "sxABC123", "\"'><>", "parameter 'name'")
    assert any(f["severity"] == "high" for f in findings)


def test_assess_escaped_is_info():
    findings = assess("<p>Hi sxABC123&lt;&gt; bye</p>", "sxABC123", "", "parameter 'name'")
    assert all(f["severity"] == "info" for f in findings)


def _run(*args):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True, timeout=120)


def test_refuses_without_confirmation():
    server, base = _server()
    try:
        out = _run(f"{base}/unescaped?name=x")
        assert out.returncode == 2
        assert "confirm-authorized" in out.stderr
    finally:
        server.shutdown()


def test_live_scan_detects_unescaped_reflection():
    server, base = _server()
    try:
        out = _run(f"{base}/unescaped?name=x", "--confirm-authorized", "--json", "/tmp/xss_test.json", "--delay", "0")
        assert out.returncode == 0, out.stderr
        assert "reflected: YES" in out.stdout
        data = json.load(open("/tmp/xss_test.json"))
        assert data["module"] == "xss"
        assert any(f["severity"] == "high" for f in data["findings"])
        os.remove("/tmp/xss_test.json")
    finally:
        server.shutdown()


def test_live_scan_escaped_page_is_clean():
    server, base = _server()
    try:
        out = _run(f"{base}/escaped?name=x", "--confirm-authorized", "--delay", "0")
        assert out.returncode == 0
        assert "reflected: YES" in out.stdout
        assert "html_breakout" not in out.stdout
        assert "REFLECTED ESCAPED" in out.stdout or "reflected_escaped" in out.stdout.lower() or "XSS risk: reflected value" in out.stdout
    finally:
        server.shutdown()


def test_live_scan_script_context_critical():
    server, base = _server()
    try:
        out = _run(f"{base}/script?name=x", "--confirm-authorized", "--delay", "0")
        assert out.returncode == 0
        assert "CRITICAL" in out.stdout
    finally:
        server.shutdown()
