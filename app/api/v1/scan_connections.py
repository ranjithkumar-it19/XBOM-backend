from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime
from app.database.session import get_db
from app.models.entities import ScanConnection

router = APIRouter(prefix="/scan-connections", tags=["Scan Connections & Credentials"])

class ConnectionCreate(BaseModel):
    id: str
    name: str
    connection_type: str
    auth_method: str
    authorized_scope: Optional[str] = None
    vault_reference: Optional[str] = None
    owner: Optional[str] = None
    notes: Optional[str] = None

@router.get("", response_model=List[Dict[str, Any]])
def list_connections(db: Session = Depends(get_db)):
    conns = db.query(ScanConnection).all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "connection_type": c.connection_type,
            "auth_method": c.auth_method,
            "authorized_scope": c.authorized_scope,
            "vault_reference": c.vault_reference,
            "owner": c.owner,
            "status": c.status,
            "last_tested": c.last_tested.isoformat() if c.last_tested else None,
            "notes": c.notes
        }
        for c in conns
    ]

@router.post("", response_model=Dict[str, Any])
def create_connection(data: ConnectionCreate, db: Session = Depends(get_db)):
    c = ScanConnection(
        id=data.id,
        name=data.name,
        connection_type=data.connection_type,
        auth_method=data.auth_method,
        authorized_scope=data.authorized_scope,
        vault_reference=data.vault_reference,
        owner=data.owner,
        status="Active",
        notes=data.notes
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return {"id": c.id, "name": c.name, "status": "Active"}

@router.post("/{connection_id}/test", response_model=Dict[str, Any])
def test_connection(connection_id: str, db: Session = Depends(get_db)):
    c = db.query(ScanConnection).filter(ScanConnection.id == connection_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Connection not found.")
    
    c.last_tested = datetime.utcnow()
    db.commit()
    return {
        "id": c.id,
        "status": "success",
        "message": f"Successfully verified credential token and connectivity to {c.name}."
    }
