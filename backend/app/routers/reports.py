from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import audit, get_current_user
from ..models import Project, Report, User
from ..schemas import FindingOut
from ..services import report as report_service

router = APIRouter(prefix="/reports", tags=["reports"])


def _owned(db: Session, user: User, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


@router.post("/{project_id}/{fmt}")
def generate(project_id: int, fmt: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    fmt = fmt.lower()
    if fmt not in ("pdf", "json", "csv"):
        raise HTTPException(status_code=422, detail="fmt must be pdf, json or csv")
    project = _owned(db, user, project_id)
    data = report_service.collect_project_data(db, project)
    builders = {"pdf": report_service.generate_pdf, "json": report_service.generate_json, "csv": report_service.generate_csv}
    content = builders[fmt](data)
    media = {"pdf": "application/pdf", "json": "application/json", "csv": "text/csv"}[fmt]
    filename = f"shadowx-audit-{project.id}-{project.name.replace(' ', '-').lower()}.{fmt}"
    db.add(Report(project_id=project.id, title=f"Audit report {project.name}", fmt=fmt,
                  summary=report_service.build_summary(data), created_by=user.id))
    audit(db, "report.generate", user, target=project.name, detail=f"fmt={fmt}")
    return StreamingResponse(
        iter([content]),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{project_id}/preview")
def preview(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    project = _owned(db, user, project_id)
    data = report_service.collect_project_data(db, project)
    return {
        "executive_summary": report_service.build_summary(data),
        "scope": [{"kind": t.kind, "value": t.value, "note": t.note} for t in project.targets],
        "methodology": {s.module: report_service.METHODOLOGY.get(s.module, "") for s in data["scans"]},
        "risk_distribution": data["by_severity"],
        "findings": [FindingOut.model_validate(f).model_dump() for f in data["findings"]],
        "generated_at": data["generated_at"],
    }
