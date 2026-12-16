"""Scan endpoints: recon, network, web, osint, vuln. All enforce the target whitelist and are audited."""
import datetime

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..deps import audit, ensure_authorized_target, get_current_user
from ..models import Finding, Scan, User
from ..schemas import ScanOut, ScanRequest
from ..security import rate_limiter
from ..services import cve_map, dns_recon, http_scan, osint_service, port_scan, tls_scan, whois_scan

router = APIRouter(prefix="/scans", tags=["scans"])

SCAN_RATE_WINDOW = 60


def _check_scan_rate(user: User) -> None:
    if not rate_limiter.check("scan", str(user.id), settings.SCAN_RATE_LIMIT, SCAN_RATE_WINDOW):
        raise HTTPException(status_code=429, detail=f"Scan rate limit exceeded ({settings.SCAN_RATE_LIMIT}/min)")


def _execute(db: Session, user: User, payload: ScanRequest, module: str, runner) -> Scan:
    _check_scan_rate(user)
    ensure_authorized_target(db, user, payload.project_id, payload.target)
    scan = Scan(project_id=payload.project_id, module=module, target=payload.target, status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    audit(db, "scan.start", user, target=payload.target, detail=f"module={module} project={payload.project_id}")
    try:
        result, findings = runner(payload)
        scan.result = result
        scan.summary = result.get("summary", "")
        scan.status = "completed"
    except Exception as exc:
        scan.status = "failed"
        scan.error = f"{type(exc).__name__}: {exc}"
        db.commit()
        audit(db, "scan.failed", user, target=payload.target, detail=f"module={module} error={scan.error[:500]}")
        raise HTTPException(status_code=502, detail=f"Scan failed: {scan.error}")
    for f in findings:
        db.add(Finding(
            scan_id=scan.id,
            title=f.get("title", "Finding")[:256],
            severity=f.get("severity", "info"),
            cvss=float(f.get("cvss") or 0.0),
            cve_ids=f.get("cve_ids", ""),
            description=f.get("description", ""),
            evidence=str(f.get("evidence", ""))[:4000],
            recommendation=f.get("recommendation", ""),
        ))
    scan.finished_at = scan.finished_at or datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    db.refresh(scan)
    audit(db, "scan.complete", user, target=payload.target,
          detail=f"module={module} status=completed findings={len(findings)}")
    return scan


@router.post("/recon", response_model=ScanOut)
def run_recon(payload: ScanRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    def runner(req: ScanRequest):
        host = dns_recon.normalize(req.target)
        dns_data = dns_recon.dns_records(host)
        subs = dns_recon.discover_subdomains(host)
        whois_data = whois_scan.whois_lookup(host)
        tls_data = tls_scan.scan_tls(host)
        summary = f"DNS records for {host}: {'resolvable' if dns_data.get('resolvable', dns_data.get('a')) else 'no records'}; {len(subs['found'])} subdomains resolved."
        findings = list(tls_data.get("findings", []))
        if not dns_data.get("resolvable", dns_data.get("a")) and not dns_data.get("mx"):
            findings.append({
                "title": "Domain does not resolve (A/MX missing)",
                "severity": "info", "cvss": 0.0,
                "description": "The domain has no A or MX records; verify it is the intended in-scope asset.",
                "evidence": f"DNS lookup for {host} returned no A/MX records.",
                "recommendation": "Confirm the scope with the asset owner before testing alternatives.",
            })
        return {"summary": summary, "dns": dns_data, "subdomains": subs, "whois": {"fields": whois_data.get("fields", {}), "server": whois_data.get("server")}, "tls": tls_data}, findings
    scan = _execute(db, user, payload, "recon", runner)
    return scan


@router.post("/network", response_model=ScanOut)
def run_network(payload: ScanRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ports = [int(p) for p in payload.options.get("ports", [])] or None

    def runner(req: ScanRequest):
        import ipaddress

        host = req.target
        try:
            ipaddress.ip_address(host)
        except ValueError:
            resolved = dns_recon.resolve_host(host)
            ips = resolved.get("ipv4") or []
            if not ips:
                raise ValueError(f"Cannot resolve {host} to an IP; scan aborted")
            host = ips[0]
        use_nmap = bool(req.options.get("use_nmap"))
        result = port_scan.scan_with_nmap(host, ports) if use_nmap else port_scan.scan_ports(host, ports)
        result["summary"] = f"{len(result['open_ports'])} open port(s) on {host} out of {result['ports_scanned']} scanned."
        return result, result["findings"]

    return _execute(db, user, payload, "network", runner)


@router.post("/web", response_model=ScanOut)
def run_web(payload: ScanRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    def runner(req: ScanRequest):
        result = http_scan.scan_web(req.target)
        techs = result.get("technologies", [])
        cve_findings = cve_map.map_tech_to_cves(techs, [result.get("headers", {}).get("server", "")])
        existing_titles = {f["title"] for f in result.get("findings", [])}
        merged = result.get("findings", []) + [c for c in cve_findings if c["title"] not in existing_titles]
        result["summary"] = (
            f"Web review of {result.get('base_url')}: status {result.get('status_code')}, "
            f"{len(techs)} technology fingerprint(s), {len(merged)} finding(s)."
        )
        return result, merged

    return _execute(db, user, payload, "web", runner)


@router.post("/osint", response_model=ScanOut)
def run_osint(payload: ScanRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    def runner(req: ScanRequest):
        result = osint_service.osint_domain(req.target)
        findings = list((result.get("tls") or {}).get("findings", []))
        web = result.get("web") or {}
        for f in web.get("findings", []):
            if f["severity"] in ("critical", "high", "medium"):
                findings.append(f)
        result["summary"] = f"OSINT correlation for {result['domain']}: {len(result['correlations'])} correlation note(s)."
        return result, findings

    return _execute(db, user, payload, "osint", runner)


@router.post("/vuln", response_model=ScanOut)
def run_vuln(payload: ScanRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    def runner(req: ScanRequest):
        target = req.target if "://" in req.target else f"https://{req.target}"
        try:
            resp = httpx.get(target, timeout=settings.SCAN_TIMEOUT_SECONDS, verify=False,
                             headers={"User-Agent": "SHADOWX-VulnAnalyzer/1.0"})
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.text[:50_000].lower()
        except (httpx.HTTPError, OSError) as exc:
            raise ValueError(f"Target unreachable: {exc}")
        techs = http_scan._fingerprint(headers, body)
        banners = [headers.get("server", ""), headers.get("x-powered-by", "")]
        findings = cve_map.map_tech_to_cves(techs, banners)
        enrichments = []
        for tech in techs[:5]:
            enrichments.append(cve_map.enrich_with_nvd(tech))
        result = {
            "summary": f"{len(techs)} technology signature(s) matched; {len(findings)} potential CVE finding(s) from the knowledge base.",
            "technologies": techs, "kb_findings": findings, "nvd_enrichment": enrichments,
        }
        return result, findings

    return _execute(db, user, payload, "vuln", runner)


@router.get("", response_model=list[ScanOut])
def list_scans(project_id: int | None = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from ..models import Project

    query = db.query(Scan).join(Project, Scan.project_id == Project.id).filter(Project.owner_id == user.id)
    if project_id:
        query = query.filter(Scan.project_id == project_id)
    return query.order_by(Scan.started_at.desc()).limit(100).all()


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if scan is None or scan.project.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan
