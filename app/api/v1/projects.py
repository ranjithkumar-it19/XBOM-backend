from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from app.database.session import get_db
from app.models.entities import Project

router = APIRouter(prefix="/projects", tags=["Projects"])

class ProjectCreate(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    business_owner: Optional[str] = None
    technical_owner: Optional[str] = None
    organization: Optional[str] = "Enterprise"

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
            "created_at": p.created_at.isoformat() if p.created_at else None
        }
        for p in projects
    ]

@router.post("", response_model=Dict[str, Any])
def create_project(data: ProjectCreate, db: Session = Depends(get_db)):
    existing = db.query(Project).filter(Project.id == data.id).first()
    if existing:
        raise HTTPException(status_code=400, detail="Project ID already exists.")
    
    p = Project(
        id=data.id,
        name=data.name,
        description=data.description,
        business_owner=data.business_owner,
        technical_owner=data.technical_owner,
        organization=data.organization
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return {"id": p.id, "name": p.name, "status": "created"}
