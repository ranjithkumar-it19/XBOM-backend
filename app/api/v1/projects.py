from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from app.database.session import get_db
from app.models.entities import AuditLog, Project
from app.api.v1.shared_routes import require_permission
from app.modules.projects.deletion import delete_project_data

router = APIRouter(prefix="/projects", tags=["Projects"])

class ProjectCreate(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    business_owner: Optional[str] = None
    technical_owner: Optional[str] = None
    organization: Optional[str] = "Enterprise"
    business_unit: Optional[str] = None
    criticality: Optional[str] = "Medium"
    status: Optional[str] = "Active"

@router.get("", response_model=List[Dict[str, Any]])
def list_projects(db: Session = Depends(get_db)):
    projects = db.query(Project).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "description": p.description,
            "business_owner": p.business_owner,
            "technical_owner": p.technical_owner,
            "organization": p.organization,
            "business_unit": p.business_unit,
            "criticality": p.criticality,
            "status": p.status,
            "created_at": p.created_at.isoformat() if p.created_at else None
        }
        for p in projects
    ]

@router.post("", response_model=Dict[str, Any])
def create_project(
    data: ProjectCreate,
    db: Session = Depends(get_db),
    actor=Depends(require_permission("project_modify")),
):
    existing = db.query(Project).filter(Project.id == data.id).first()
    if existing:
        raise HTTPException(status_code=400, detail="Project ID already exists.")
    
    p = Project(
        id=data.id,
        name=data.name,
        description=data.description,
        business_owner=data.business_owner,
        technical_owner=data.technical_owner,
        organization=data.organization,
        business_unit=data.business_unit,
        criticality=data.criticality or "Medium",
        status=data.status or "Active",
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return {"id": p.id, "name": p.name, "status": "created"}

@router.delete("/{project_id}", response_model=Dict[str, Any])
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    actor=Depends(require_permission("project_modify")),
):
    try:
        if not delete_project_data(db, project_id):
            raise HTTPException(status_code=404, detail="Project not found.")
        db.add(AuditLog(
            user_email=actor.get("sub", "unknown"),
            action="delete",
            resource_type="project",
            resource_id=project_id,
            details={"project_data_deleted": True},
        ))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"id": project_id, "status": "deleted"}
