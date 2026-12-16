from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import audit, get_current_user
from ..models import Project, Target, User
from ..schemas import TargetCreate, TargetOut

router = APIRouter(prefix="/projects/{project_id}/targets", tags=["targets"])


def _owned(db: Session, user: User, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


@router.get("", response_model=list[TargetOut])
def list_targets(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _owned(db, user, project_id)
    return db.query(Target).filter(Target.project_id == project_id).all()


@router.post("", response_model=TargetOut, status_code=201)
def add_target(project_id: int, payload: TargetCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    project = _owned(db, user, project_id)
    if not project.authorized:
        raise HTTPException(
            status_code=403,
            detail="Attach an explicit authorization (set 'authorized' with an authorization_ref on the project) before adding targets.",
        )
    existing = db.query(Target).filter(Target.project_id == project_id, Target.value == payload.value.lower()).first()
    if existing:
        raise HTTPException(status_code=409, detail="Target already whitelisted for this project")
    target = Target(project_id=project_id, kind=payload.kind, value=payload.value.lower(), note=payload.note)
    db.add(target)
    db.commit()
    db.refresh(target)
    audit(db, "target.add", user, target=target.value, detail=f"project={project.name} kind={target.kind}")
    return target


@router.delete("/{target_id}", status_code=204)
def delete_target(project_id: int, target_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _owned(db, user, project_id)
    target = db.get(Target, target_id)
    if target is None or target.project_id != project_id:
        raise HTTPException(status_code=404, detail="Target not found")
    audit(db, "target.remove", user, target=target.value)
    db.delete(target)
    db.commit()
