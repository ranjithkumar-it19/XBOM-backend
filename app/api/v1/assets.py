from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from app.database.session import get_db
from app.models.entities import Asset
from app.api.v1.shared_routes import require_permission

router = APIRouter(prefix="/assets", tags=["Asset Registry"])

class AssetCreate(BaseModel):
    id: str
    project_id: str
    name: str
    category: str
    business_owner: Optional[str] = None
    technical_owner: Optional[str] = None
    environment: Optional[str] = "Production"
    hosting_location: Optional[str] = "On-premises"
    business_criticality: Optional[str] = "High"
    exposure: Optional[str] = "Public"

@router.get("", response_model=List[Dict[str, Any]])
def list_assets(
    project_id: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(Asset)
    if project_id:
        query = query.filter(Asset.project_id == project_id)
    if category:
        query = query.filter(Asset.category == category)
    if search:
        query = query.filter(Asset.name.ilike(f"%{search}%"))

    assets = query.all()
    return [
        {
            "id": a.id,
            "project_id": a.project_id,
            "name": a.name,
            "category": a.category,
            "business_owner": a.business_owner,
            "technical_owner": a.technical_owner,
            "environment": a.environment,
            "hosting_location": a.hosting_location,
            "business_criticality": a.business_criticality,
            "exposure": a.exposure,
            "lifecycle_status": a.lifecycle_status,
            "scan_authorization": a.scan_authorization,
            "created_at": a.created_at.isoformat() if a.created_at else None
        }
        for a in assets
    ]

@router.post("", response_model=Dict[str, Any])
def create_asset(
    data: AssetCreate,
    db: Session = Depends(get_db),
    actor=Depends(require_permission("asset_modify")),
):
    existing = db.query(Asset).filter(Asset.id == data.id).first()
    if existing:
        raise HTTPException(status_code=400, detail="Asset ID already exists.")

    a = Asset(
        id=data.id,
        project_id=data.project_id,
        name=data.name,
        category=data.category,
        business_owner=data.business_owner,
        technical_owner=data.technical_owner,
        environment=data.environment or "Production",
        hosting_location=data.hosting_location or "On-premises",
        business_criticality=data.business_criticality or "High",
        exposure=data.exposure or "Public"
    )
    db.add(a)
    db.commit()
    db.refresh(a)
    return {"id": a.id, "name": a.name, "category": a.category, "status": "created"}
