from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import AuditLog, Finding, Project, Scan, User

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("")
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    projects = db.query(Project).filter(Project.owner_id == user.id).all()
    project_ids = [p.id for p in projects]

    severity_counts = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    module_counts: dict[str, int] = {}
    scan_status_counts = dict.fromkeys(("completed", "failed", "running"), 0)
    if project_ids:
        severity_rows = (
            db.query(Finding.severity, func.count(Finding.id))
            .join(Scan, Finding.scan_id == Scan.id)
            .filter(Scan.project_id.in_(project_ids))
            .group_by(Finding.severity)
            .all()
        )
        for severity, count in severity_rows:
            severity_counts[severity] = count
        module_rows = db.query(Scan.module, func.count(Scan.id)).filter(Scan.project_id.in_(project_ids)).group_by(Scan.module).all()
        module_counts = {module: count for module, count in module_rows}
        status_rows = db.query(Scan.status, func.count(Scan.id)).filter(Scan.project_id.in_(project_ids)).group_by(Scan.status).all()
        for status, count in status_rows:
            scan_status_counts[status] = count

    since = datetime.now(timezone.utc) - timedelta(days=14)
    timeline_rows = (
        db.query(Scan.started_at, Scan.module)
        .filter(Scan.project_id.in_(project_ids), Scan.started_at >= since)
        .all() if project_ids else []
    )
    timeline: dict[str, int] = {}
    for started_at, _module in timeline_rows:
        day = started_at.date().isoformat()
        timeline[day] = timeline.get(day, 0) + 1

    recent_scans = (
        db.query(Scan).filter(Scan.project_id.in_(project_ids)).order_by(Scan.started_at.desc()).limit(10).all()
        if project_ids else []
    )
    recent_activity = (
        db.query(AuditLog).filter(AuditLog.user_id == user.id).order_by(AuditLog.created_at.desc()).limit(10).all()
    )
    total_findings = sum(severity_counts.values())
    return {
        "totals": {
            "projects": len(projects),
            "active_projects": sum(1 for p in projects if p.status == "active"),
            "scans": sum(scan_status_counts.values()),
            "findings": total_findings,
        },
        "severity_counts": severity_counts,
        "module_counts": module_counts,
        "scan_status_counts": scan_status_counts,
        "timeline_14d": [{"day": day, "scans": count} for day, count in sorted(timeline.items())],
        "recent_scans": [
            {
                "id": s.id, "module": s.module, "target": s.target, "status": s.status,
                "project_id": s.project_id, "started_at": s.started_at.isoformat(),
            }
            for s in recent_scans
        ],
        "recent_activity": [
            {"action": a.action, "target": a.target, "detail": a.detail, "created_at": a.created_at.isoformat()}
            for a in recent_activity
        ],
    }
