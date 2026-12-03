from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
import uuid

from app.database.session import get_db
from app.models.entities import AssetEvidence
from app.modules.evidence.redaction import redact_sensitive_text

router = APIRouter(prefix="/evidence", tags=["Evidence Registry"])


class EvidenceCreate(BaseModel):
    project_id: str
    scan_id: Optional[str] = None
    asset_id: Optional[str] = None
    evidence_type: str
    evidence_source: str
    source_location: Optional[str] = None
    line_number: Optional[int] = None
    artifact_hash: Optional[str] = None
    secure_evidence_reference: Optional[str] = None
    observation_type: str
    confidence: str = "Unknown"


@router.get("")
def list_evidence(
    project_id: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    query = db.query(AssetEvidence)
    if project_id:
        query = query.filter(AssetEvidence.project_id == project_id)
    return [
        {
            "id": item.id,
            "evidence_id": item.evidence_id,
            "project_id": item.project_id,
            "scan_id": item.scan_id,
            "asset_id": item.asset_id,
            "evidence_type": item.evidence_type,
            "evidence_source": item.evidence_source,
            "source_location": item.source_location,
            "line_number": item.line_number,
            "artifact_hash": item.artifact_hash,
            "secure_evidence_reference": item.secure_evidence_reference,
            "observation_type": item.observation_type,
            "confidence": item.confidence,
            "collection_timestamp": item.collection_timestamp.isoformat() if item.collection_timestamp else None,
            "verification_status": item.verification_status,
        }
        for item in query.all()
    ]


@router.post("", status_code=201)
def create_evidence(data: EvidenceCreate, db: Session = Depends(get_db)):
    evidence_id = f"EVD-{uuid.uuid4().hex[:10].upper()}"
    item = AssetEvidence(
        evidence_id=evidence_id,
        project_id=data.project_id,
        scan_id=data.scan_id,
        asset_id=data.asset_id,
        evidence_type=data.evidence_type,
        evidence_source=data.evidence_source,
        source_location=redact_sensitive_text(data.source_location),
        line_number=data.line_number,
        artifact_hash=data.artifact_hash,
        secure_evidence_reference=redact_sensitive_text(data.secure_evidence_reference),
        observation_type=data.observation_type,
        confidence=data.confidence,
        collection_timestamp=datetime.utcnow(),
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"evidence_id": item.evidence_id, "verification_status": item.verification_status}
