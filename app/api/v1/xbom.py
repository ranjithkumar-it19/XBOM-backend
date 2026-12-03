from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime
from app.database.session import get_db
from app.models.entities import (
    AssetRelationship, SoftwareComponent, CryptoAsset, Project, AssetEvidence,
    BomDocument, BomComparison, BomChange
)
from app.modules.correlation.engine import CorrelationEngine

router = APIRouter(prefix="/xbom", tags=["Unified X-BOM & Correlation"])

class VerificationRequest(BaseModel):
    verified_by: Optional[str] = "Security Analyst"
    notes: Optional[str] = None
    evidence_id: Optional[str] = None

class BomSnapshotRequest(BaseModel):
    project_id: str
    bom_type: str
    document_version: str
    bom_format: str
    document_hash: str
    storage_reference: str
    asset_id: Optional[str] = None
    release_id: Optional[str] = None
    scan_id: Optional[str] = None
    schema_version: Optional[str] = None
    previous_bom_id: Optional[str] = None

class BomComparisonRequest(BaseModel):
    project_id: str
    before_bom_id: str
    after_bom_id: str
    inventory_changes: Optional[List[Dict[str, Any]]] = None
    vulnerability_intelligence_changes: Optional[List[Dict[str, Any]]] = None
    risk_impact: Optional[str] = None

@router.post("/bom-snapshots", response_model=Dict[str, Any], status_code=201)
def register_bom_snapshot(data: BomSnapshotRequest, db: Session = Depends(get_db)):
    import uuid
    bom_id = f"BOM-{uuid.uuid4().hex[:10].upper()}"
    if data.previous_bom_id:
        previous = db.query(BomDocument).filter(
            BomDocument.bom_id == data.previous_bom_id
        ).first()
        if previous:
            previous.snapshot_status = "Superseded"
    snapshot = BomDocument(
        bom_id=bom_id,
        previous_bom_id=data.previous_bom_id,
        project_id=data.project_id,
        asset_id=data.asset_id,
        release_id=data.release_id,
        scan_id=data.scan_id,
        bom_type=data.bom_type,
        document_version=data.document_version,
        bom_format=data.bom_format,
        schema_version=data.schema_version,
        document_hash=data.document_hash,
        storage_reference=data.storage_reference,
        validation_status="Validated" if data.document_hash else "Not validated",
        snapshot_status="Current",
    )
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)
    return {
        "bom_id": snapshot.bom_id,
        "document_hash": snapshot.document_hash,
        "snapshot_status": snapshot.snapshot_status,
    }

@router.get("/bom-snapshots", response_model=List[Dict[str, Any]])
def list_bom_snapshots(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(BomDocument)
    if project_id:
        query = query.filter(BomDocument.project_id == project_id)
    return [
        {
            "bom_id": item.bom_id,
            "previous_bom_id": item.previous_bom_id,
            "project_id": item.project_id,
            "bom_type": item.bom_type,
            "document_version": item.document_version,
            "document_hash": item.document_hash,
            "snapshot_status": item.snapshot_status,
            "generation_timestamp": item.generation_timestamp.isoformat() if item.generation_timestamp else None,
        }
        for item in query.order_by(BomDocument.generation_timestamp.desc()).all()
    ]

def compare_bom_snapshots(data: BomComparisonRequest, db: Session):
    before = db.query(BomDocument).filter(BomDocument.bom_id == data.before_bom_id).first()
    after = db.query(BomDocument).filter(BomDocument.bom_id == data.after_bom_id).first()
    if not before or not after:
        raise HTTPException(status_code=404, detail="One or both BOM snapshots were not found.")
    if before.project_id != data.project_id or after.project_id != data.project_id:
        raise HTTPException(status_code=403, detail="BOM snapshots do not belong to this project.")

    inventory = data.inventory_changes or []
    intelligence = data.vulnerability_intelligence_changes or []
    import uuid
    comparison_id = f"CMP-{uuid.uuid4().hex[:10].upper()}"
    comparison = BomComparison(
        comparison_id=comparison_id,
        project_id=data.project_id,
        before_bom_id=data.before_bom_id,
        after_bom_id=data.after_bom_id,
        change_summary={
            "inventory": inventory,
            "vulnerability_intelligence": intelligence,
        },
        risk_impact=data.risk_impact,
    )
    db.add(comparison)
    for change in inventory:
        db.add(BomChange(
            comparison_id=comparison_id,
            change_type=str(change.get("change_type", "Modified")),
            entity_type=str(change.get("entity_type", "Inventory")),
            entity_id=str(change.get("entity_id", "Unknown")),
            field_name=change.get("field_name"),
            before_value=change.get("before"),
            after_value=change.get("after"),
            change_evidence=change.get("evidence"),
        ))
    for change in intelligence:
        db.add(BomChange(
            comparison_id=comparison_id,
            change_type=str(change.get("change_type", "Updated")),
            entity_type="Vulnerability intelligence",
            entity_id=str(change.get("entity_id", "Unknown")),
            field_name=change.get("field_name"),
            before_value=change.get("before"),
            after_value=change.get("after"),
            change_evidence=change.get("evidence"),
        ))
    db.commit()
    db.refresh(comparison)
    return {
        "comparison_id": comparison.comparison_id,
        "before_bom_id": comparison.before_bom_id,
        "after_bom_id": comparison.after_bom_id,
        "inventory": inventory,
        "vulnerability_intelligence": intelligence,
        "risk_impact": comparison.risk_impact,
    }

@router.post("/bom-comparisons", response_model=Dict[str, Any])
def create_bom_comparison(data: BomComparisonRequest, db: Session = Depends(get_db)):
    return compare_bom_snapshots(data, db)

@router.get("/relationships", response_model=List[Dict[str, Any]])
def list_relationships(
    project_id: Optional[str] = Query("PRJ-001"),
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id)
    if status and status != "All":
        query = query.filter(AssetRelationship.status == status)

    rels = query.all()
    return [
        {
            "id": r.id,
            "relationship_id": r.relationship_id,
            "source_id": r.source_id,
            "source_type": r.source_type,
            "target_id": r.target_id,
            "target_type": r.target_type,
            "relationship_type": r.relationship_type,
            "status": r.status,
            "confidence": r.confidence,
            "evidence": r.evidence,
            "discovery_source": r.discovery_source,
            "verified_by": r.verified_by,
            "first_observed": r.first_observed.isoformat() if r.first_observed else None,
            "last_observed": r.last_observed.isoformat() if r.last_observed else None
        }
        for r in rels
    ]

@router.post("/relationships/{relationship_id}/verify", response_model=Dict[str, Any])
def verify_relationship(
    relationship_id: str,
    data: VerificationRequest,
    db: Session = Depends(get_db)
):
    rel = db.query(AssetRelationship).filter(AssetRelationship.relationship_id == relationship_id).first()
    if not rel:
        raise HTTPException(status_code=404, detail="Relationship not found.")
    if not data.evidence_id:
        raise HTTPException(
            status_code=422,
            detail="Verified relationships require an evidence ID.",
        )
    evidence = db.query(AssetEvidence).filter(
        AssetEvidence.evidence_id == data.evidence_id
    ).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Supporting evidence not found.")

    rel.status = "Verified"
    rel.verified_by = data.verified_by
    rel.verification_notes = data.notes
    rel.last_observed = datetime.utcnow()
    db.commit()

    return {"relationship_id": rel.relationship_id, "status": "Verified"}

@router.post("/relationships/{relationship_id}/reject", response_model=Dict[str, Any])
def reject_relationship(
    relationship_id: str,
    data: VerificationRequest,
    db: Session = Depends(get_db)
):
    rel = db.query(AssetRelationship).filter(AssetRelationship.relationship_id == relationship_id).first()
    if not rel:
        raise HTTPException(status_code=404, detail="Relationship not found.")

    rel.status = "Rejected"
    rel.verified_by = data.verified_by
    rel.verification_notes = data.notes
    db.commit()

    return {"relationship_id": rel.relationship_id, "status": "Rejected"}

@router.post("/correlate", response_model=Dict[str, Any])
def run_correlation(
    project_id: str = Query("PRJ-001"),
    db: Session = Depends(get_db)
):
    engine = CorrelationEngine(db)
    results = engine.correlate_project(project_id)
    return {
        "status": "success",
        "correlations_established": len(results),
        "details": results
    }

@router.get("/graph", response_model=Dict[str, Any])
def get_relationship_graph(
    project_id: Optional[str] = Query("PRJ-001"),
    db: Session = Depends(get_db)
):
    """
    Returns graph representation formatted specifically for React Flow nodes and edges.
    """
    comps = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id).all()
    crypto = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id).all()
    rels = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id).all()

    nodes = []
    edges = []

    project = db.query(Project).filter(Project.id == project_id).first()
    project_name = project.name if project else project_id

    # Application Root Node
    nodes.append({
        "id": f"root-{project_id}",
        "type": "input",
        "data": {"label": f"Project: {project_name}", "category": "Root Application", "risk": "Moderate"},
        "position": {"x": 400, "y": 40}
    })

    # Software Component Nodes (left branch)
    y_offset = 150
    for idx, c in enumerate(comps[:8]):
        node_id = f"comp-{c.sbom_id}"
        nodes.append({
            "id": node_id,
            "type": "default",
            "data": {
                "label": f"{c.name} @ {c.version}",
                "category": f"Software {c.component_type}",
                "purl": c.purl,
                "risk": f"Score {int(c.max_open_risk)}"
            },
            "position": {"x": 100, "y": y_offset}
        })
        # Edge from root
        edges.append({
            "id": f"e-root-{node_id}",
            "source": f"root-{project_id}",
            "target": node_id,
            "label": "contains",
            "animated": False
        })
        y_offset += 90

    # Cryptographic Asset Nodes (right branch)
    y_crypto = 150
    for idx, ca in enumerate(crypto[:8]):
        node_id = f"crypto-{ca.cbom_id}"
        nodes.append({
            "id": node_id,
            "type": "output",
            "data": {
                "label": f"{ca.algorithm} ({ca.crypto_asset_type})",
                "category": f"PQC: {ca.quantum_vulnerable}",
                "hndl": ca.hndl_exposure,
                "replacement": ca.recommended_replacement or "Standard"
            },
            "position": {"x": 750, "y": y_crypto}
        })
        # Edge from root
        edges.append({
            "id": f"e-root-{node_id}",
            "source": f"root-{project_id}",
            "target": node_id,
            "label": "configured_with",
            "animated": False
        })
        y_crypto += 90

    # Cross-layer edges (Software to Cryptography)
    for r in rels:
        src_node = f"comp-{r.source_id}"
        tgt_node = f"crypto-{r.target_id}"
        edges.append({
            "id": f"rel-{r.relationship_id}",
            "source": src_node,
            "target": tgt_node,
            "label": f"{r.relationship_type} ({r.status})",
            "animated": r.status == "Verified",
            "style": {"stroke": "#22C55E" if r.status == "Verified" else "#F59E0B", "strokeWidth": 2}
        })

    return {"nodes": nodes, "edges": edges}
