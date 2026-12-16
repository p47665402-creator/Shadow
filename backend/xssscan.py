#!/usr/bin/env python3
"""SHADOW X XSS Hunter — reflected XSS discovery for authorized targets.

Standalone tool: standard library only (no httpx, works anywhere Python runs).

Ethics and method:
- Injects INERT unique markers only (e.g. "sxk7q2m9z1\"'><>()"), never executable
  exploit code. Nothing can execute; the tool measures reflection and context.
- GET requests plus inert form submissions, bounded by --max-requests, honoring --delay.
- Requires --confirm-authorized for every target.

Usage:
    python xssscan.py "http://10.0.0.5/dvwa/vulnerabilities/xss_r/?name=x" --confirm-authorized
    python xssscan.py "http://10.0.0.5/search" --data "q=x&page=1" --confirm-authorized --json xss.json
    python xssscan.py "http://10.0.0.5/search?q=x" --confirm-authorized --report md
"""
import argparse
import html as html_module
import json
import random
import re
import string
import ssl
import sys
import time
from html.parser import HTMLParser
from urllib import parse as uparse
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler

AUTH_BANNER = (
    "SHADOW X XSS Hunter — authorized security testing only.\n"
    "You confirm you have explicit permission to test this target.\n"
    "Pass --confirm-authorized to acknowledge this."
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
USER_AGENT = "SHADOWX-XSSHunter/1.0 (authorized audit; inert markers only)"
UNQUOTED_PROBE = "\"'><>(){}"

VERDICTS = {
    "javascript": (
        "critical", 9.1,
        "The parameter is reflected inside a <script> block. Any breaking character "
        "(quotes, semicolons, closing tags) gives direct JavaScript execution.",
        "Encode data for the JavaScript context (JSON-serialize and use safe embedding), "
        "or move the value into a data attribute and read it with textContent.",
    ),
    "attribute_quoted_break": (
        "high", 8.1,
        "The parameter is reflected inside a quoted HTML attribute and the quote "
        "character is not neutralized: the attribute can be closed and new attributes "
        "(event handlers) injected.",
        "HTML-encode the value for the attribute context (&quot; &amp; ...) and quote "
        "all attributes in templates.",
    ),
    "attribute_unquoted": (
        "high", 8.1,
        "The parameter is reflected inside an unquoted HTML attribute: a single space "
        "allows injecting additional attributes.",
        "Always quote attributes and HTML-encode the value (attribute-context encoding).",
    ),
    "html_breakout": (
        "high", 8.1,
        "The parameter is reflected in the HTML body with '<' and '>' surviving "
        "unescaped: arbitrary tags can be injected (reflected XSS).",
        "Apply context-aware HTML-encoding on output and add a Content-Security-Policy.",
    ),
    "html_partial": (
        "medium", 5.4,
        "The parameter is reflected in the HTML body and some special characters "
        "survive unescaped, enabling attribute or entity-based injection techniques.",
        "Encode all HTML special characters (< > \" ' &) in the output; verify the "
        "encoder used by the framework.",
    ),
    "reflected_escaped": (
        "info", 0.0,
        "The value is reflected but HTML-escaped: not directly exploitable as XSS. "
        "Verify encoding is applied in every context where the value is reused.",
        "Keep the encoding and verify other output contexts (JavaScript, attributes, URLs).",
    ),
}


def make_opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return build_opener(HTTPSHandler(context=ctx))


def fetch(opener, url, data=None):
    req = Request(url, data=data.encode() if data else None, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.getcode(), resp.read(500_000).decode("utf-8", errors="replace")
    except HTTPError as exc:
        body = exc.read(500_000).decode("utf-8", errors="replace")
        return exc.code, body
    except (URLError, OSError, ValueError) as exc:
        return 0, f"__FETCH_ERROR__ {type(exc).__name__}: {exc}"


def marker_token() -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "sx" + "".join(random.choice(alphabet) for _ in range(8))


def query_params(url: str) -> dict:
    parsed = uparse.urlparse(url)
    return {k: v[-1] for k, v in uparse.parse_qs(parsed.query, keep_blank_values=True).items()}


def set_param(url: str, name: str, value: str) -> str:
    parsed = uparse.urlparse(url)
    query = dict(uparse.parse_qsl(parsed.query, keep_blank_values=True))
    query[name] = value
    return uparse.urlunparse(parsed._replace(query=uparse.urlencode(query)))


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._current = {"action": attrs.get("action", ""), "method": (attrs.get("method") or "get").lower(), "inputs": []}
        elif tag in ("input", "textarea") and self._current is not None:
            name = attrs.get("name")
            if name:
                self._current["inputs"].append(name)
        elif tag == "form" and self._current is None:
            pass

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def extract_forms(body: str) -> list[dict]:
    parser = FormParser()
    try:
        parser.feed(body)
    except Exception:
        pass
    return parser.forms


def reflection_contexts(body: str, marker: str) -> list[dict]:
    """Locate each reflection and classify its HTML context."""
    contexts = []
    for match in re.finditer(re.escape(marker), body):
        idx = match.start()
        script_open = body.rfind("<script", 0, idx)
        script_close = body.rfind("</script", 0, idx)
        if script_open != -1 and (script_close == -1 or script_close < script_open):
            contexts.append({"context": "javascript", "index": idx})
            continue
        tag_open = body.rfind("<", 0, idx)
        tag_close = body.rfind(">", 0, idx)
        if tag_open != -1 and (tag_close == -1 or tag_close < tag_open):
            segment = body[tag_open:idx]
            m = re.search(r'=\s*(["\']?)\s*$', segment)
            if m:
                contexts.append({"context": "attribute", "quote": m.group(1), "index": idx})
            else:
                contexts.append({"context": "tag", "index": idx})
        else:
            contexts.append({"context": "html", "index": idx})
    return contexts


def surviving_chars(body: str, marker: str, probe: str) -> str:
    """Return which probe characters appear literally (unescaped) next to a reflection."""
    survived = ""
    for match in re.finditer(re.escape(marker), body):
        window = body[match.end(): match.end() + len(probe) + 4]
        for ch in probe:
            if ch in window and ch not in survived:
                survived += ch
    return survived


SEVERITY_CVSS = {"critical": 9.1, "high": 8.1, "medium": 5.4, "low": 3.1, "info": 0.0}


def _finding(severity, title, description, evidence, recommendation) -> dict:
    return {
        "title": title, "severity": severity, "cvss": SEVERITY_CVSS[severity], "cve_ids": "",
        "description": description, "evidence": evidence[:500], "recommendation": recommendation,
    }


def assess(body: str, marker: str, probe_result: str | None, location: str) -> list[dict]:
    """Turn reflection observations into findings."""
    contexts = reflection_contexts(body, marker)
    findings = []
    seen = set()
    for ctx in contexts:
        kind = ctx["context"]
        survived = probe_result if probe_result is not None else surviving_chars(body, marker, UNQUOTED_PROBE)
        if kind == "javascript":
            key = f"javascript:{location}"
            if key not in seen:
                seen.add(key)
                desc, fix, sev = VERDICTS["javascript"][2], VERDICTS["javascript"][3], "critical"
                findings.append(_finding(sev, f"XSS risk: reflection inside <script> ({location})", desc,
                                         f"Marker '{marker}' reflected in script context; probe chars surviving: '{survived or 'none sent'}'", fix))
        elif kind == "attribute":
            quote = ctx.get("quote", "")
            if quote and '"' in survived or quote and "'" in survived:
                sev = "attribute_quoted_break"
            elif not quote:
                sev = "attribute_unquoted"
            else:
                sev = "attribute_quoted_break" if any(c in survived for c in "\"'") else "reflected_escaped"
            key = f"attribute:{sev}:{location}"
            if key not in seen:
                seen.add(key)
                desc, fix = VERDICTS[sev][2], VERDICTS[sev][3]
                findings.append(_finding(VERDICTS[sev][0], f"XSS risk: reflection in HTML attribute ({location})", desc,
                                         f"Marker reflected in attribute (quote: {quote or 'none'}); surviving probe chars: '{survived}'", fix))
        elif kind == "tag":
            key = f"tag:{location}"
            if key not in seen:
                seen.add(key)
                findings.append(_finding("medium", f"XSS risk: reflection inside a tag ({location})",
                                         "Reflection inside a tag but outside an attribute value; assess whether attributes can be injected.",
                                         f"Marker reflected in tag context; surviving probe chars: '{survived}'",
                                         "Encode the value and avoid reflecting user input inside tags."))
        else:
            if "<" in survived:
                sev = "html_breakout"
            elif any(c in survived for c in "\"'><"):
                sev = "html_partial"
            else:
                sev = "reflected_escaped"
            key = f"html:{sev}:{location}"
            if key not in seen:
                seen.add(key)
                desc, fix = VERDICTS[sev][2], VERDICTS[sev][3]
                findings.append(_finding(VERDICTS[sev][0], f"XSS risk: reflected value in HTML body ({location})", desc,
                                         f"Marker reflected in body; surviving probe chars: '{survived or 'none'}'", fix))
    if not contexts:
        findings.append(_finding("info", f"No reflection detected ({location})",
                                 "The test marker was not reflected in the response.",
                                 f"Marker '{marker}' absent from the response body.",
                                 "Nothing to fix for this parameter; consider DOM-based sinks review."))
    return findings


def scan_url(opener, url: str, params: dict, args, state: dict) -> list[dict]:
    findings: list[dict] = []
    for name in list(params)[: args.max_params]:
        if state["budget"] <= 0:
            print(f"  Request budget exhausted ({args.max_requests}); stopping.")
            break
        token = marker_token()
        probe_url = set_param(url, name, token)
        status, body = fetch(opener, probe_url)
        state["budget"] -= 1
        if body.startswith("__FETCH_ERROR__"):
            print(f"  [{name}] fetch failed: {body[len('__FETCH_ERROR__'):]}")
            continue
        reflected = token in body
        print(f"  [{name}] status {status} | reflected: {'YES' if reflected else 'no'}")
        if not reflected:
            findings += assess(body, token, None, f"parameter '{name}'")
            time.sleep(args.delay)
            continue
        probe = token + UNQUOTED_PROBE
        probe_result = None
        if state["budget"] > 0:
            _, body2 = fetch(opener, set_param(url, name, probe))
            state["budget"] -= 1
            probe_result = surviving_chars(body2, token, UNQUOTED_PROBE)
        findings += assess(body, token, probe_result, f"parameter '{name}'")
        time.sleep(args.delay)
    return findings


def scan_forms(opener, url: str, body: str, base_url: str, args, state: dict) -> list[dict]:
    findings: list[dict] = []
    parsed = uparse.urlparse(url)
    for form in extract_forms(body)[: args.max_forms]:
        action = uparse.urljoin(base_url, form["action"] or str(parsed.path))
        target = action if action.startswith("http") else uparse.urljoin(base_url, action)
        for name in form["inputs"][: args.max_params]:
            if state["budget"] <= 0:
                break
            token = marker_token()
            payload = {n: token if n == name else "x" for n in form["inputs"]}
            data = uparse.urlencode(payload)
            if form["method"] == "post":
                status, resp = fetch(opener, target, data=data)
            else:
                status, resp = fetch(opener, target + ("&" if "?" in target else "?") + data)
            state["budget"] -= 1
            if resp.startswith("__FETCH_ERROR__"):
                continue
            reflected = token in resp
            print(f"  [form:{form['method']}:{name}] status {status} | reflected: {'YES' if reflected else 'no'}")
            if reflected:
                probe = token + UNQUOTED_PROBE
                probe_result = None
                if state["budget"] > 0:
                    payload2 = {n: probe if n == name else "x" for n in form["inputs"]}
                    if form["method"] == "post":
                        _, resp2 = fetch(opener, target, data=uparse.urlencode(payload2))
                    else:
                        _, resp2 = fetch(opener, target + ("&" if "?" in target else "?") + uparse.urlencode(payload2))
                    state["budget"] -= 1
                    probe_result = surviving_chars(resp2, token, UNQUOTED_PROBE)
                findings += assess(resp, token, probe_result, f"form field '{name}' ({form['method']} {target})")
            time.sleep(args.delay)
    return findings


def dedupe(findings: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 5)):
        key = (f["title"], f["evidence"][:120])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="xssscan",
        description="SHADOW X XSS Hunter — reflected XSS discovery with inert markers. Authorized targets only.",
    )
    parser.add_argument("url", help="Target URL (with query parameters to test, or use --data)")
    parser.add_argument("--data", help="Additional parameters as 'a=1&b=2' to test")
    parser.add_argument("--param", action="append", help="Test only these parameter names (repeatable)")
    parser.add_argument("--max-params", type=int, default=12)
    parser.add_argument("--max-forms", type=int, default=3)
    parser.add_argument("--max-requests", type=int, default=60)
    parser.add_argument("--delay", type=float, default=0.3, help="Seconds between requests")
    parser.add_argument("--confirm-authorized", action="store_true", help="Required: confirm explicit authorization")
    parser.add_argument("--json", metavar="FILE", help="Save results as JSON (compatible with cli.py report)")
    parser.add_argument("--report", choices=("md", "html"), help="Also write a Markdown/HTML report")
    args = parser.parse_args()

    if not args.confirm_authorized:
        print(AUTH_BANNER, file=sys.stderr)
        return 2

    print("\n== SHADOW X XSS HUNTER ==")
    print(f"  Target: {args.url}")
    print("  Method: inert markers only — no executable payload is ever sent.")

    opener = make_opener()
    state = {"budget": args.max_requests}
    params = query_params(args.url)
    if args.data:
        params.update(dict(uparse.parse_qsl(args.data, keep_blank_values=True)))
    if args.param:
        params = {k: v for k, v in params.items() if k in set(args.param)}
        for name in args.param:
            params.setdefault(name, "x")

    findings: list[dict] = []
    if params:
        print(f"  Query parameters to test: {', '.join(list(params)[: args.max_params])}")
        findings += scan_url(opener, args.url, params, args, state)
    else:
        print("  No query parameters in the URL; testing discovered forms only.")

    status, body = fetch(opener, args.url)
    if not body.startswith("__FETCH_ERROR__"):
        forms = extract_forms(body)
        if forms:
            print(f"  Forms discovered: {len(forms)}")
            findings += scan_forms(opener, args.url, body, args.url, args, state)
    else:
        print(f"  Initial fetch failed: {body[len('__FETCH_ERROR__'):]}")
        return 1

    findings = dedupe(findings)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    print(f"\n  Findings ({len(findings)}): {counts}")
    for f in findings:
        print(f"  ▸ [{f['severity'].upper():8}] {f['title']} (CVSS {f['cvss']:.1f})")
        print(f"      {f['description']}")
        print(f"      Evidence: {f['evidence'][:160]}")
        print(f"      Fix: {f['recommendation']}")
    if not params and not extract_forms(body):
        print("\n  No parameters or forms to test — provide a URL with ?param=value or --data.")

    result = {"target": args.url, "method": "inert-marker reflection analysis", "severity_counts": counts}
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"module": "xss", "result": result, "findings": findings}, fh, indent=2, ensure_ascii=False)
        print(f"\n  Results saved to {args.json} (use 'python cli.py report {args.json} --format html' for a full report)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
