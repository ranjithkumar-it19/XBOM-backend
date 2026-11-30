from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime
from app.database.session import get_db
from app.models.entities import AssetRelationship, SoftwareComponent, CryptoAsset, Project
from app.modules.correlation.engine import CorrelationEngine

router = APIRouter(prefix="/xbom", tags=["Unified X-BOM & Correlation"])

class VerificationRequest(BaseModel):
    verified_by: Optional[str] = "Security Analyst"
    notes: Optional[str] = None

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
