from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import audit, get_current_user
from ..models import Finding, Project, Scan, User
from ..schemas import FindingOut
from ..services.cve_map import CVE_KB, enrich_with_nvd

router = APIRouter(prefix="/vulns", tags=["vulnerabilities"])


@router.get("", response_model=list[FindingOut])
def list_findings(
    severity: str | None = None,
    project_id: int | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = (
        db.query(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .filter(Project.owner_id == user.id)
    )
    if severity:
        query = query.filter(Finding.severity == severity)
    if project_id:
        query = query.filter(Scan.project_id == project_id)
    return query.order_by(Finding.cvss.desc()).limit(500).all()


@router.get("/knowledge-base")
def knowledge_base(user: User = Depends(get_current_user)):
    return [
        {
            "product": entry["product"],
            "cves": [
                {"id": cve, "cvss": score, "severity": sev, "description": desc}
                for cve, score, sev, desc in entry["cves"]
            ],
            "recommendation": entry["recommendation"],
        }
        for entry in CVE_KB
    ]


@router.get("/nvd-search")
def nvd_search(keyword: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not keyword.strip():
        raise HTTPException(status_code=422, detail="keyword is required")
    audit(db, "vuln.nvd_search", user, detail=f"keyword={keyword.strip()[:64]}")
    return enrich_with_nvd(keyword.strip()[:64])
