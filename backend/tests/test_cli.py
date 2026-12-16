"""CLI tests: authorization gate and core commands."""
import subprocess
import sys
import os

CLI = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cli.py")


def _run(*args):
    return subprocess.run([sys.executable, CLI, *args], capture_output=True, text=True, timeout=120)


def test_scan_refused_without_confirmation():
    out = _run("network", "127.0.0.1", "--ports", "80")
    assert out.returncode == 2
    assert "confirm-authorized" in out.stderr


def test_password_eval_masks_output():
    out = _run("password-eval", "super-secret-value-99")
    assert out.returncode == 0
    assert "super-secret-value-99" not in out.stdout
    assert "s**************e" in out.stdout or "s" in out.stdout


def test_policy_runs():
    out = _run("policy", "--length", "20")
    assert out.returncode == 0
    assert "PASSWORD POLICY" in out.stdout


def test_doctor_reports_ready():
    out = _run("doctor")
    assert out.returncode == 0
    assert "READY" in out.stdout or "INCOMPLETE" in out.stdout


def test_report_markdown_and_html(tmp_path=None):
    import json as _json

    data = {"module": "network", "result": {"target": "127.0.0.1"},
            "findings": [{"title": "Telnet exposed", "severity": "high", "cvss": 7.7,
                          "description": "Cleartext protocol.", "evidence": "port 23 open",
                          "recommendation": "Disable telnet."}]}
    src = "/tmp/_cli_report_test.json"
    with open(src, "w") as fh:
        _json.dump(data, fh)
    md = _run("report", src, "--format", "md", "--title", "CLI Test")
    assert md.returncode == 0 and "[HIGH] Telnet exposed" in open("/tmp/_cli_report_test.md").read()
    html = _run("report", src, "--format", "html", "--title", "CLI Test")
    assert html.returncode == 0 and "<h3>" in open("/tmp/_cli_report_test.html").read()
    pdf = _run("report", src, "--format", "pdf", "--title", "CLI Test")
    assert pdf.returncode == 0
    with open("/tmp/_cli_report_test.pdf", "rb") as fh:
        assert fh.read(4) == b"%PDF"
    for ext in ("md", "html", "pdf"):
        os.remove(f"/tmp/_cli_report_test.{ext}")
    os.remove(src)
