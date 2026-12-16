"""Professional report generation: PDF (reportlab), JSON, CSV."""
import csv
import io
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import Finding, Project, Scan

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

METHODOLOGY = {
    "recon": "Passive DNS reconnaissance: resolution, records (A/AAAA/MX/NS/TXT/SOA), reverse DNS, subdomain discovery via dictionary resolution.",
    "network": "Bounded TCP connect-scan of common ports with banner grabbing; nmap -sV delegation when installed. No destructive probes.",
    "web": "Passive web review: security headers, cookie flags, technology fingerprinting, exposure of sensitive paths (GET only).",
    "osint": "Correlation of public data: DNS, WHOIS, certificate transparency logs, live TLS and HTTP observations.",
    "vuln": "CVE correlation against a curated knowledge base matched to detected technologies, with NVD enrichment when available.",
}


def collect_project_data(db: Session, project: Project) -> dict:
    scans = db.query(Scan).filter(Scan.project_id == project.id).order_by(Scan.started_at).all()
    findings = db.query(Finding).join(Scan).filter(Scan.project_id == project.id).all()
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 5))
    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    return {
        "project": project,
        "scans": scans,
        "findings": findings,
        "by_severity": by_severity,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def build_summary(data: dict) -> str:
    project = data["project"]
    sev = data["by_severity"]
    total = len(data["findings"])
    return (
        f"Audit '{project.name}' ({project.client or 'internal'}) covered {len(project.targets)} authorized "
        f"target(s) with {len(data['scans'])} scan(s). {total} finding(s) identified: "
        f"{sev['critical']} critical, {sev['high']} high, {sev['medium']} medium, {sev['low']} low, {sev['info']} informational. "
        f"Remediation should start with critical and high severity items."
    )


def generate_pdf(data: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    project: Project = data["project"]
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ShadowTitle", parent=styles["Title"], textColor=colors.HexColor("#00e676"))
    heading = ParagraphStyle("ShadowHeading", parent=styles["Heading2"], textColor=colors.HexColor("#101418"))
    body = ParagraphStyle("ShadowBody", parent=styles["BodyText"], fontSize=9.5, leading=13)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title=f"SHADOW X Report - {project.name}")
    story = [
        Paragraph("SHADOW X", title_style),
        Paragraph("ADVANCED CYBERSECURITY &amp; PENTEST LAB", styles["Italic"]),
        Spacer(1, 0.4 * cm),
        Paragraph(f"Audit report: {project.name}", heading),
        Paragraph(build_summary(data), body),
        Spacer(1, 0.3 * cm),
        Paragraph("1. Scope of the audit", heading),
        Table(
            [["Type", "Target", "Note"]] + [[t.kind, t.value, t.note or "-"] for t in project.targets],
            colWidths=[3 * cm, 8 * cm, 6 * cm],
            style=TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f5e9"))]),
        ) if project.targets else Paragraph("No registered targets.", body),
        Paragraph(f"Authorization reference: {project.authorization_ref or 'N/A'}", body),
        Spacer(1, 0.3 * cm),
        Paragraph("2. Methodology", heading),
    ]
    modules_run = sorted({s.module for s in data["scans"]})
    for module in modules_run:
        story.append(Paragraph(f"<b>{module}</b>: {METHODOLOGY.get(module, 'Custom analysis.')}", body))
    story += [Spacer(1, 0.3 * cm), Paragraph("3. Risk distribution", heading)]
    sev = data["by_severity"]
    story.append(Table(
        [["Severity", "Count"], *[[s.capitalize(), str(sev.get(s, 0))] for s in SEVERITY_ORDER]],
        colWidths=[5 * cm, 3 * cm],
        style=TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f5e9"))]),
    ))
    story += [Spacer(1, 0.3 * cm), Paragraph("4. Findings", heading)]
    if not data["findings"]:
        story.append(Paragraph("No findings recorded for this project.", body))
    for i, f in enumerate(data["findings"], start=1):
        story.append(Paragraph(
            f"<b>{i}. [{f.severity.upper()}] {f.title}</b>"
            + (f" (CVSS {f.cvss:.1f}, {f.cve_ids})" if f.cve_ids else (f" (CVSS {f.cvss:.1f})" if f.cvss else "")),
            body,
        ))
        story.append(Paragraph(f"<i>Description:</i> {f.description}", body))
        if f.evidence:
            story.append(Paragraph(f"<i>Evidence:</i> {f.evidence[:500]}", body))
        story.append(Paragraph(f"<i>Recommendation:</i> {f.recommendation}", body))
        story.append(Spacer(1, 0.2 * cm))
    story += [
        Spacer(1, 0.3 * cm),
        Paragraph("5. Remediation plan", heading),
        Paragraph(
            "Order: (1) critical items within 48h - patch or isolate; (2) high within one week - patch, restrict exposure, "
            "enable MFA; (3) medium within a month - hardening headers, TLS policy, service exposure; (4) low/info - "
            "continuous improvement. Re-run the relevant SHADOW X module after each fix and keep this report as evidence "
            f"of the audit trail. Generated {data['generated_at']}.",
            body,
        ),
    ]
    doc.build(story)
    return buffer.getvalue()


def generate_json(data: dict) -> bytes:
    project: Project = data["project"]
    payload = {
        "report": "SHADOW X audit report",
        "generated_at": data["generated_at"],
        "executive_summary": build_summary(data),
        "project": {"id": project.id, "name": project.name, "client": project.client, "authorization_ref": project.authorization_ref},
        "scope": [{"kind": t.kind, "value": t.value, "note": t.note} for t in project.targets],
        "methodology": {s.module: METHODOLOGY.get(s.module) for s in data["scans"]},
        "risk_distribution": data["by_severity"],
        "findings": [
            {
                "scan_id": f.scan_id, "title": f.title, "severity": f.severity, "cvss": f.cvss,
                "cve_ids": f.cve_ids, "description": f.description, "evidence": f.evidence,
                "recommendation": f.recommendation,
            }
            for f in data["findings"]
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False).encode()


def generate_csv(data: dict) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["severity", "cvss", "cve_ids", "title", "description", "evidence", "recommendation"])
    for f in data["findings"]:
        writer.writerow([f.severity, f.cvss, f.cve_ids, f.title, f.description, f.evidence, f.recommendation])
    return buffer.getvalue().encode()
