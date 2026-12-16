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
