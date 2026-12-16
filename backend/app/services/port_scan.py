"""Network scanner: TCP port discovery, service banners, optional nmap integration.

Connect-scan only (no SYN floods, no destructive probes), thread-bounded.
"""
import concurrent.futures
import shutil
import socket
import subprocess

from ..config import settings

TOP_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt", 8888: "sun-answerbook",
    27017: "mongod", 9200: "elasticsearch", 11211: "memcached", 5984: "couchdb",
}


def _grab_banner(ip: str, port: int) -> str:
    try:
        with socket.create_connection((ip, port), timeout=settings.SCAN_TIMEOUT_SECONDS) as sock:
            sock.settimeout(2.0)
            try:
                data = sock.recv(256)
                return data.decode("utf-8", errors="replace").strip()[:256]
            except (socket.timeout, OSError):
                return ""
    except (socket.timeout, OSError):
        return ""


def _probe_port(ip: str, port: int, timeout: float) -> dict | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return {"port": port, "state": "open", "service": TOP_PORTS.get(port, "unknown")}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan_ports(target: str, ports: list[int] | None = None, with_banners: bool = True) -> dict:
    ports = ports or sorted(TOP_PORTS)
    timeout = settings.SCAN_TIMEOUT_SECONDS
    max_threads = min(settings.MAX_SCAN_THREADS, max(len(ports), 1))
    open_ports: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as pool:
        futures = {pool.submit(_probe_port, target, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
    open_ports.sort(key=lambda x: x["port"])
    if with_banners:
        for entry in open_ports:
            banner = _grab_banner(target, entry["port"])
            if banner:
                entry["banner"] = banner
    risky = {
        23: ("Telnet exposed", "high", 7.7, "Telnet transmits everything, including credentials, in cleartext.",
             "Disable telnet; use SSH with key authentication."),
        21: ("FTP exposed", "medium", 5.3, "FTP is cleartext; anonymous access may leak files.",
             "Use SFTP/FTPS and disable anonymous login."),
        445: ("SMB exposed", "medium", 5.3, "SMB is a common ransomware propagation path.",
             "Restrict SMB 445 at the firewall; enforce SMBv3 and signing."),
        3389: ("RDP exposed", "high", 8.1, "RDP exposed to the network is a frequent ransomware entry point.",
             "Put RDP behind a VPN, enforce NLA and MFA."),
        6379: ("Redis exposed without TLS", "high", 8.2, "Unauthenticated Redis allows data theft and, historically, RCE.",
             "Bind to loopback, set requirepass and ACLs."),
        9200: ("Elasticsearch exposed", "high", 8.2, "Unauthenticated Elasticsearch exposes all indexed data.",
             "Enable authentication and network restrictions."),
        27017: ("MongoDB exposed", "high", 8.2, "MongoDB without auth exposes all databases.",
             "Enable authorization and bind to trusted interfaces."),
        11211: ("Memcached exposed", "high", 8.2, "Exposed memcached is abused for data theft and UDP amplification.",
             "Bind to loopback and firewall it."),
    }
    findings = []
    for entry in open_ports:
        if entry["port"] in risky:
            title, severity, cvss, desc, fix = risky[entry["port"]]
            findings.append({
                "title": title, "severity": severity, "cvss": cvss, "description": desc,
                "evidence": f"port {entry['port']} open on {target}",
                "recommendation": fix,
            })
    return {"target": target, "ports_scanned": len(ports), "open_ports": open_ports, "findings": findings}


def scan_with_nmap(target: str, ports: list[int] | None = None) -> dict:
    """Version detection via local nmap when available; falls back to the pure-Python scan."""
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        result = scan_ports(target, ports)
        result["engine"] = "python-socket (nmap not installed)"
        return result
    port_args = ",".join(str(p) for p in (ports or sorted(TOP_PORTS)))
    cmd = [nmap_path, "-Pn", "-sV", "--version-light", "-p", port_args, "--open", target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (subprocess.TimeoutExpired, OSError) as exc:
        result = scan_ports(target, ports)
        result["engine"] = f"python-socket (nmap failed: {exc})"
        return result
    open_ports: list[dict] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "open":
            entry = {"port": int(parts[0].split("/")[0]), "state": "open", "service": parts[2]}
            if len(parts) >= 4:
                entry["version"] = " ".join(parts[3:6])
            open_ports.append(entry)
    return {
        "target": target, "engine": "nmap -sV", "ports_scanned": len(ports or TOP_PORTS),
        "open_ports": open_ports,
        "findings": scan_ports(target, [e["port"] for e in open_ports], with_banners=False)["findings"],
    }
