from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from collections import Counter
from app.database.session import get_db
from app.models.entities import (
    SoftwareComponent, SoftwareDependency, SoftwareVulnerability,
    LicenseReview, AssetRelationship
)

router = APIRouter(prefix="/sbom", tags=["SBOM Module"])

@router.get("/components", response_model=Dict[str, Any])
def list_components(
    project_id: Optional[str] = Query("PRJ-001"),
    type: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    license: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db)
):
    query = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id)

    if type and type != "All Types":
        query = query.filter(SoftwareComponent.component_type == type)
    if license and license != "All Licenses":
        query = query.filter(
            (SoftwareComponent.concluded_license == license) | (SoftwareComponent.declared_license == license)
        )
    if status and status != "All":
        query = query.filter(SoftwareComponent.lifecycle == status)
    if search:
        s = f"%{search}%"
        query = query.filter(
            (SoftwareComponent.name.ilike(s)) | (SoftwareComponent.purl.ilike(s)) | (SoftwareComponent.version.ilike(s))
        )

    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()

    item_ids = [c.sbom_id for c in items]
    vulns = db.query(SoftwareVulnerability).filter(SoftwareVulnerability.sbom_id.in_(item_ids)).all() if item_ids else []
    rels = db.query(AssetRelationship).filter(AssetRelationship.source_id.in_(item_ids)).all() if item_ids else []

    vulns_by_id: Dict[str, list] = {}
    for v in vulns:
        vulns_by_id.setdefault(v.sbom_id, []).append(v)
    rel_counts = Counter(r.source_id for r in rels)

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": c.id,
                "sbom_id": c.sbom_id,
                "name": c.name,
                "version": c.version,
                "type": c.component_type,
                "ecosystem": c.ecosystem,
                "purl": c.purl,
                "license": c.concluded_license or c.declared_license or "MIT",
                "dependency_scope": c.dependency_scope,
                "directness": c.directness,
                "install_path": c.install_path,
                "criticality": c.criticality,
                "exposure": c.exposure,
                "vulnerabilities": {
                    "total": len(vulns_by_id.get(c.sbom_id, [])) or (c.open_findings or 0),
                    "critical": sum(1 for v in vulns_by_id.get(c.sbom_id, []) if (v.cvss_base or 0) >= 9.0),
                    "high": sum(1 for v in vulns_by_id.get(c.sbom_id, []) if 7.0 <= (v.cvss_base or 0) < 9.0),
                    "medium": sum(1 for v in vulns_by_id.get(c.sbom_id, []) if 4.0 <= (v.cvss_base or 0) < 7.0),
                },
                "risk_score": int(c.max_open_risk) if c.max_open_risk else 0,
                "linked_crypto_assets": rel_counts.get(c.sbom_id, 0),
                "cbom_link_status": c.cbom_link_status,
                "remediation_status": c.remediation_status,
                "status": c.lifecycle or "Supported",
                "notes": c.notes
            }
            for c in items
        ]
    }

@router.get("/dependencies", response_model=List[Dict[str, Any]])
def list_dependencies(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    deps = db.query(SoftwareDependency).filter(SoftwareDependency.project_id == project_id).all()
    return [
        {
            "id": d.id,
            "relationship_id": d.relationship_id,
            "source": d.source_component_id,
            "target": d.target_component_id,
            "type": d.type,
            "scope": d.scope,
            "evidence": d.evidence,
            "confidence": d.confidence
        }
        for d in deps
    ]

@router.get("/vulnerabilities", response_model=List[Dict[str, Any]])
def list_vulnerabilities(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    comp_ids = [
        c.sbom_id
        for c in db.query(SoftwareComponent.sbom_id).filter(SoftwareComponent.project_id == project_id).all()
    ]
    vulns = db.query(SoftwareVulnerability).filter(SoftwareVulnerability.sbom_id.in_(comp_ids)).all() if comp_ids else []
    return [
        {
            "id": v.id,
            "finding_id": v.finding_id,
            "sbom_id": v.sbom_id,
            "component_name": v.component_name,
            "component_version": v.component_version,
            "advisory_id": v.advisory_id,
            "source": v.source,
            "cvss_base": v.cvss_base,
            "cvss_version": v.cvss_version,
            "known_exploited": v.known_exploited,
            "reachability": v.reachability,
            "criticality": v.criticality,
            "exposure": v.exposure,
            "fixed_version": v.fixed_version,
            "evidence": v.evidence,
            "owner": v.owner,
            "status": v.status,
            "risk_score": v.risk_score,
            "priority": v.priority,
            "notes": v.notes
        }
        for v in vulns
    ]

class VulnUpdateRequest(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = None

@router.patch("/vulnerabilities/{finding_id}", response_model=Dict[str, Any])
def update_vulnerability(finding_id: str, data: VulnUpdateRequest, db: Session = Depends(get_db)):
    v = db.query(SoftwareVulnerability).filter(SoftwareVulnerability.finding_id == finding_id).first()
    if not v:
        raise HTTPException(status_code=404, detail="Vulnerability finding not found.")
    if data.status is not None:
        v.status = data.status
    if data.owner is not None:
        v.owner = data.owner
    db.commit()
    return {"finding_id": v.finding_id, "status": v.status, "owner": v.owner}

@router.get("/licenses", response_model=List[Dict[str, Any]])
def list_license_reviews(db: Session = Depends(get_db)):
    reviews = db.query(LicenseReview).all()
    return [
        {
            "id": r.id,
            "review_id": r.review_id,
            "sbom_id": r.sbom_id,
            "declared_license": r.declared_license,
            "concluded_license": r.concluded_license,
            "policy_decision": r.policy_decision,
            "owner": r.owner,
            "status": r.status,
            "notes": r.notes
        }
        for r in reviews
    ]
