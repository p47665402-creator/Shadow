"""SHADOW X CLI — command-line access to the scan engines, no web UI required.

Same engines as the API, same ethics: scanning requires an explicit authorization
confirmation on the command line, and nothing is destructive.

Usage:
    python cli.py network 127.0.0.1 --ports 22,80,8000 --confirm-authorized
    python cli.py recon example.com --confirm-authorized --json result.json
    python cli.py password-eval "123456" "MyS3cretPass!42"
    python cli.py policy
"""
import argparse
import json
import sys

from app.services import cve_map, dns_recon, http_scan, password_lab, port_scan, tls_scan, whois_scan

AUTH_BANNER = (
    "SHADOW X — authorized security auditing only.\n"
    "You confirm you have explicit permission to test this target.\n"
    "Pass --confirm-authorized to acknowledge this."
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _print_findings(findings: list[dict]) -> None:
    if not findings:
        print("\n  No findings.")
        return
    print(f"\n  Findings ({len(findings)}):")
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.get("severity", "info"), 5)):
        cvss = f"CVSS {f['cvss']:.1f}" if f.get("cvss") else "CVSS —"
        cve = f" [{f['cve_ids']}]" if f.get("cve_ids") else ""
        print(f"  ▸ [{f.get('severity', 'info').upper():8}] {f.get('title', '')} ({cvss}){cve}")
        if f.get("description"):
            print(f"      {f['description']}")
        if f.get("evidence"):
            print(f"      Evidence: {str(f['evidence'])[:200]}")
        if f.get("recommendation"):
            print(f"      Fix: {f['recommendation']}")


def _finish(result: dict, findings: list[dict], args, extra_print=None) -> int:
    if extra_print:
        extra_print()
    _print_findings(findings)
    if getattr(args, "json", None):
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"result": result, "findings": findings}, fh, indent=2, ensure_ascii=False)
        print(f"\n  Full results saved to {args.json}")
    return 0


def cmd_recon(args) -> int:
    host = dns_recon.normalize(args.target)
    print(f"\n== RECON: {host} ==")
    dns_data = dns_recon.dns_records(host)
    print(f"  Resolvable: {bool(dns_data.get('resolvable', dns_data.get('a')))}")
    for key in ("a", "aaaa", "mx", "ns", "txt", "soa"):
        values = dns_data.get(key) or []
        if values:
            print(f"  {key.upper():5}: {', '.join(v[:80] for v in values[:6])}")
    subs = dns_recon.discover_subdomains(host)
    print(f"  Subdomains resolved ({len(subs['found'])}/{subs['checked']} checked):")
    for s in subs["found"][:25]:
        print(f"    {s['subdomain']} -> {', '.join(s['ips'][:3])}")
    tls_data = tls_scan.scan_tls(host)
    if tls_data.get("has_tls"):
        print(f"  TLS: {tls_data.get('protocol')} certificate")
        cert = tls_data.get("certificate") or {}
        if cert.get("not_after"):
            print(f"    not_after: {cert['not_after']}  (days left: {tls_data.get('days_until_expiry')})")
        if cert.get("issuer"):
            print(f"    issuer: {cert['issuer'][:100]}")
    elif tls_data.get("error"):
        print(f"  TLS: no usable TLS ({str(tls_data['error'])[:80]})")
    whois_data = whois_scan.whois_lookup(host)
    fields = whois_data.get("fields", {})
    if fields:
        print(f"  WHOIS ({whois_data.get('server')}):")
        for key, values in list(fields.items())[:8]:
            print(f"    {key}: {', '.join(values[:3])[:100]}")
    findings = list(tls_data.get("findings", []))
    return _finish({"dns": dns_data, "subdomains": subs, "tls": tls_data, "whois": fields}, findings, args)


def cmd_network(args) -> int:
    target = args.target
    if ":" not in target and dns_recon.is_ip(target) is False:
        resolved = dns_recon.resolve_host(target)
        ips = resolved.get("ipv4") or []
        if not ips:
            print(f"Cannot resolve {target}; aborting.")
            return 1
        print(f"Resolved {target} -> {ips[0]}")
        target = ips[0]
    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()] or None
    print(f"\n== NETWORK SCAN: {target} ==")
    if args.nmap:
        result = port_scan.scan_with_nmap(target, ports)
    else:
        result = port_scan.scan_ports(target, ports)
    engine = result.get("engine", "python-socket")
    print(f"  Engine: {engine} | ports scanned: {result['ports_scanned']}")
    print(f"  Open ports ({len(result['open_ports'])}):")
    for entry in result["open_ports"]:
        extra = entry.get("version") or entry.get("banner") or ""
        print(f"    {entry['port']:>5}  {entry['service']:<18} {extra[:60]}")
    return _finish(result, result["findings"], args)


def cmd_web(args) -> int:
    base = args.target if "://" in args.target else f"https://{args.target}"
    print(f"\n== WEB SECURITY: {base} ==")
    result = http_scan.scan_web(base)
    if not result.get("reachable"):
        print(f"  Target unreachable: {result.get('error')}")
        return 1
    print(f"  Status: {result['status_code']}" + (f" (redirected to {result['redirected_to']})" if result.get("redirected_to") else ""))
    print(f"  Technologies: {', '.join(result.get('technologies', [])) or 'none detected'}")
    print(f"  Cookies: {len(result.get('cookies', []))} | Exposed paths: {len(result.get('exposed_paths', []))}")
    for item in result.get("exposed_paths", []):
        print(f"    {item['status']} {item['path']} — {item['note']}")
    cve_findings = cve_map.map_tech_to_cves(result.get("technologies", []), [result.get("headers", {}).get("server", "")])
    findings = result.get("findings", []) + cve_findings
    return _finish(result, findings, args)


def cmd_vuln(args) -> int:
    import httpx

    from app.config import settings

    target = args.target if "://" in args.target else f"https://{args.target}"
    print(f"\n== VULN ANALYZER: {target} ==")
    try:
        resp = httpx.get(target, timeout=settings.SCAN_TIMEOUT_SECONDS, verify=False,
                         headers={"User-Agent": "SHADOWX-CLI/1.0 (authorized audit)"})
    except (httpx.HTTPError, OSError) as exc:
        print(f"  Target unreachable: {exc}")
        return 1
    headers = {k.lower(): v for k, v in resp.headers.items()}
    techs = http_scan._fingerprint(headers, resp.text[:50_000].lower())
    banners = [headers.get("server", ""), headers.get("x-powered-by", "")]
    print(f"  Server: {headers.get('server', 'n/a')} | X-Powered-By: {headers.get('x-powered-by', 'n/a')}")
    print(f"  Technologies: {', '.join(techs) or 'none detected'}")
    findings = cve_map.map_tech_to_cves(techs, banners)
    for tech in techs[:3]:
        nvd = cve_map.enrich_with_nvd(tech)
        if nvd.get("vulnerabilities"):
            print(f"  NVD live results for '{tech}':")
            for v in nvd["vulnerabilities"][:5]:
                print(f"    {v.get('id')} [{v.get('severity')}] CVSS {v.get('cvss')} — {str(v.get('description', ''))[:100]}")
        elif nvd.get("error"):
            print(f"  NVD live lookup unavailable ({str(nvd['error'])[:60]}); offline KB used.")
            break
    return _finish({"technologies": techs}, findings, args)


def cmd_password_eval(args) -> int:
    passwords = [p for p in args.passwords if p]
    if not passwords:
        print("Provide at least one test password.")
        return 1
    print("\n== PASSWORD SECURITY LAB (in-memory, masked output) ==")
    out = password_lab.batch_check(passwords)
    print(f"  Distribution: {out['distribution']}")
    for r in out["results"]:
        print(f"\n  {r['password_masked']}: score {r['score']}/100 [{r['label'].upper()}] "
              f"entropy {r['entropy_bits']} bits, length {r['length']}")
        for issue in r["issues"]:
            print(f"    ⚠ {issue}")
        est = r["time_to_crack_estimates"]
        print(f"    Crack estimates: online throttled {est['online_throttled']} | "
              f"offline bcrypt {est['offline_bcrypt']} | GPU SHA-256 {est['offline_sha256_gpu']}")
    print(f"\n  {out['note']}")
    return _finish(out, [], args)


def cmd_hash_compare(args) -> int:
    out = password_lab.compare_hashes(args.sample)
    print(f"\n== HASH COMPARISON (test string) ==")
    for row in out["hashes"]:
        print(f"  {row['algorithm']:<9} {row['digest'][:48]}  ({row['time_ms']} ms)")
    print("\n  Verdicts:")
    for algo, verdict in out["verdicts"].items():
        print(f"    {algo:<12} {verdict}")
    return _finish(out, [], args)


def cmd_policy(args) -> int:
    out = password_lab.generate_policy(length=args.length)
    print("\n== PASSWORD POLICY (NIST SP 800-63B aligned) ==")
    for key, value in out["policy"].items():
        print(f"  {key}: {value}")
    print(f"\n  Example ({out['example_entropy_bits']} bits): {out['example_password']}")
    print(f"  {out['note']}")
    return _finish(out, [], args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadowx", description="SHADOW X CLI — authorized security auditing only.")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_scan(name, help_text, fn):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("target", help="Target you are authorized to test")
        p.add_argument("--confirm-authorized", action="store_true",
                       help="Required: confirm you have explicit authorization for this target")
        p.add_argument("--json", metavar="FILE", help="Save full results as JSON")
        p.set_defaults(func=fn)
        return p

    add_scan("recon", "DNS, subdomains, WHOIS, TLS metadata", cmd_recon)
    p_net = add_scan("network", "TCP port scan with banner grabbing", cmd_network)
    p_net.add_argument("--ports", default="", help="Comma-separated ports (default: common ports)")
    p_net.add_argument("--nmap", action="store_true", help="Use nmap -sV if installed")
    add_scan("web", "Security headers, cookies, tech, exposed paths", cmd_web)
    add_scan("vuln", "CVE correlation + NVD live lookup", cmd_vuln)

    p_eval = sub.add_parser("password-eval", help="Evaluate test password strength (in-memory, masked)")
    p_eval.add_argument("passwords", nargs="*", help="Test passwords (never real credentials)")
    p_eval.add_argument("--json", metavar="FILE")
    p_eval.set_defaults(func=cmd_password_eval)

    p_hash = sub.add_parser("hash-compare", help="Compare hash algorithms on a test string")
    p_hash.add_argument("--sample", default="SHADOW-X-test-string")
    p_hash.set_defaults(func=cmd_hash_compare)

    p_pol = sub.add_parser("policy", help="Generate a password policy + example")
    p_pol.add_argument("--length", type=int, default=16)
    p_pol.set_defaults(func=cmd_policy)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "confirm_authorized", None) is False and args.command in ("recon", "network", "web", "vuln"):
        print(AUTH_BANNER, file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
