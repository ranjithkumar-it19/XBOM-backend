from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from collections import Counter
from app.database.session import get_db
from app.models.entities import (
    SoftwareComponent, SoftwareDependency, SoftwareVulnerability,
    LicenseReview, AssetRelationship, VexAssessment,
    BomQualityAssessment, SupplyChainAssessment
)
from app.modules.integrations.advisories import AdvisoryClient
import uuid
from datetime import datetime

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

@router.get("/dependencies/impact", response_model=Dict[str, Any])
def dependency_impact(
    component_id: str = Query(...),
    project_id: Optional[str] = Query("PRJ-001"),
    db: Session = Depends(get_db),
):
    deps = db.query(SoftwareDependency).filter(
        SoftwareDependency.project_id == project_id
    ).all()

    reverse = {}
    for dep in deps:
        reverse.setdefault(dep.target_component_id, []).append(dep.source_component_id)

    visited = set()
    circular = False
    stack = [component_id]
    while stack:
        current = stack.pop()
        if current in visited:
            circular = True
            continue
        visited.add(current)
        stack.extend(reverse.get(current, []))

    visited.discard(component_id)
    return {
        "component_id": component_id,
        "dependent_component_ids": sorted(visited),
        "circular_dependency_detected": circular,
    }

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
            "cvss_vector": v.cvss_vector,
            "cve_ids": v.cve_ids or [],
            "ghsa_ids": v.ghsa_ids or [],
            "osv_ids": v.osv_ids or [],
            "cwe_ids": v.cwe_ids or [],
            "epss_score": v.epss_score,
            "epss_percentile": v.epss_percentile,
            "epss_assessment_date": v.epss_assessment_date.isoformat() if v.epss_assessment_date else None,
            "known_exploited": v.known_exploited,
            "kev_added_date": v.kev_added_date.isoformat() if v.kev_added_date else None,
            "affected_version_ranges": v.affected_version_ranges or [],
            "fixed_versions": v.fixed_versions or [],
            "advisory_publication_date": v.advisory_publication_date.isoformat() if v.advisory_publication_date else None,
            "advisory_modification_date": v.advisory_modification_date.isoformat() if v.advisory_modification_date else None,
            "exploitation_evidence": v.exploitation_evidence,
            "patch_available": v.patch_available,
            "first_detected": v.first_detected.isoformat() if v.first_detected else None,
            "last_detected": v.last_detected.isoformat() if v.last_detected else None,
            "advisory_reference_url": v.advisory_reference_url,
            "applicability": v.applicability,
            "remediation_priority": v.remediation_priority,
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

class VexCreateRequest(BaseModel):
    bom_id: str
    component_id: str
    vulnerability_id: str
    status: str
    justification: Optional[str] = None
    impact_statement: Optional[str] = None
    action_statement: Optional[str] = None
    evidence_id: Optional[str] = None
    assessment_owner: Optional[str] = None

class VexApproveRequest(BaseModel):
    reviewer: str

@router.post("/vex", response_model=Dict[str, Any], status_code=201)
def create_vex_assessment(data: VexCreateRequest, db: Session = Depends(get_db)):
    allowed = {"Affected", "Not affected", "Fixed", "Under investigation"}
    if data.status not in allowed:
        raise HTTPException(status_code=422, detail="Invalid VEX status.")
    if data.status == "Not affected" and not data.evidence_id:
        raise HTTPException(status_code=422, detail="Not affected requires evidence.")

    vex_id = f"VEX-{uuid.uuid4().hex[:10].upper()}"
    assessment = VexAssessment(
        vex_id=vex_id,
        bom_id=data.bom_id,
        component_id=data.component_id,
        vulnerability_id=data.vulnerability_id,
        vex_status=data.status,
        justification=data.justification,
        impact_statement=data.impact_statement,
        action_statement=data.action_statement,
        evidence_id=data.evidence_id,
        assessment_owner=data.assessment_owner,
        assessment_timestamp=datetime.utcnow(),
        approval_status="Draft",
        revision_history=[],
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)
    return {
        "vex_id": assessment.vex_id,
        "status": assessment.vex_status,
        "approval_status": assessment.approval_status,
        "evidence_id": assessment.evidence_id,
    }

@router.get("/vex", response_model=List[Dict[str, Any]])
def list_vex_assessments(db: Session = Depends(get_db)):
    return [
        {
            "vex_id": item.vex_id,
            "bom_id": item.bom_id,
            "component_id": item.component_id,
            "vulnerability_id": item.vulnerability_id,
            "status": item.vex_status,
            "evidence_id": item.evidence_id,
            "approval_status": item.approval_status,
            "reviewer": item.reviewer,
            "assessment_owner": item.assessment_owner,
        }
        for item in db.query(VexAssessment).all()
    ]

@router.post("/vex/{vex_id}/approve", response_model=Dict[str, Any])
def approve_vex_assessment(vex_id: str, data: VexApproveRequest, db: Session = Depends(get_db)):
    item = db.query(VexAssessment).filter(VexAssessment.vex_id == vex_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="VEX assessment not found.")
    item.approval_status = "Approved"
    item.reviewer = data.reviewer
    db.commit()
    return {"vex_id": item.vex_id, "approval_status": item.approval_status, "reviewer": item.reviewer}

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

class BomQualityRequest(BaseModel):
    project_id: str
    bom_id: str
    scope_status: str = "Partial"
    required_field_coverage: Dict[str, Any]
    missing_field_details: Optional[Dict[str, Any]] = None
    unresolved_components: int = 0
    unsupported_targets: Optional[List[str]] = None
    known_unknowns: Optional[List[str]] = None
    scanner_limitations: Optional[List[str]] = None
    schema_validation_status: str = "Not assessed"
    recommendations: Optional[List[str]] = None

class SupplyChainAssessmentRequest(BaseModel):
    project_id: str
    component_id: str
    package_registry: Optional[str] = None
    supplier: Optional[str] = None
    maintainer_reference: Optional[str] = None
    source_repository: Optional[str] = None
    repository_maintenance_status: Optional[str] = None
    security_policy_available: str = "Unknown"
    maintenance_activity: Optional[str] = None
    package_signature_status: str = "Unknown"
    provenance_availability: str = "Unknown"
    supplier_risk: str = "Unknown"
    supporting_evidence_id: Optional[str] = None

@router.post("/quality", response_model=Dict[str, Any], status_code=201)
def assess_bom_quality(data: BomQualityRequest, db: Session = Depends(get_db)):
    coverage = data.required_field_coverage
    assessed = {}
    for field_name, values in coverage.items():
        if isinstance(values, dict) and "present" in values and "denominator" in values:
            present = int(values["present"])
            denominator = int(values["denominator"])
            assessed[field_name] = {
                "present": present,
                "denominator": denominator,
                "percentage": round((present / denominator) * 100, 2) if denominator else 0.0,
            }
        else:
            assessed[field_name] = values

    assessment_id = f"BOMQ-{uuid.uuid4().hex[:10].upper()}"
    item = BomQualityAssessment(
        assessment_id=assessment_id,
        project_id=data.project_id,
        bom_id=data.bom_id,
        scope_status=data.scope_status,
        required_field_coverage=assessed,
        missing_field_details=data.missing_field_details,
        unresolved_components=data.unresolved_components,
        unsupported_targets=data.unsupported_targets,
        known_unknowns=data.known_unknowns,
        scanner_limitations=data.scanner_limitations,
        schema_validation_status=data.schema_validation_status,
        recommendations=data.recommendations,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"assessment_id": item.assessment_id, "required_field_coverage": item.required_field_coverage}

@router.get("/quality", response_model=List[Dict[str, Any]])
def list_bom_quality(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(BomQualityAssessment)
    if project_id:
        query = query.filter(BomQualityAssessment.project_id == project_id)
    return [
        {
            "assessment_id": item.assessment_id,
            "project_id": item.project_id,
            "bom_id": item.bom_id,
            "scope_status": item.scope_status,
            "required_field_coverage": item.required_field_coverage,
            "unresolved_components": item.unresolved_components,
            "schema_validation_status": item.schema_validation_status,
        }
        for item in query.all()
    ]

@router.post("/supply-chain-risk", response_model=Dict[str, Any], status_code=201)
def assess_supply_chain(data: SupplyChainAssessmentRequest, db: Session = Depends(get_db)):
    assessment_id = f"SCR-{uuid.uuid4().hex[:10].upper()}"
    item = SupplyChainAssessment(
        assessment_id=assessment_id,
        project_id=data.project_id,
        component_id=data.component_id,
        package_registry=data.package_registry,
        supplier=data.supplier,
        maintainer_reference=data.maintainer_reference,
        source_repository=data.source_repository,
        repository_maintenance_status=data.repository_maintenance_status,
        security_policy_available=data.security_policy_available,
        maintenance_activity=data.maintenance_activity,
        package_signature_status=data.package_signature_status,
        provenance_availability=data.provenance_availability,
        supplier_risk=data.supplier_risk,
        supporting_evidence_id=data.supporting_evidence_id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return {
        "assessment_id": item.assessment_id,
        "component_id": item.component_id,
        "supplier_risk": item.supplier_risk,
        "supporting_evidence_id": item.supporting_evidence_id,
    }

@router.get("/supply-chain-risk", response_model=List[Dict[str, Any]])
def list_supply_chain_assessments(project_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    query = db.query(SupplyChainAssessment)
    if project_id:
        query = query.filter(SupplyChainAssessment.project_id == project_id)
    return [
        {
            "assessment_id": item.assessment_id,
            "project_id": item.project_id,
            "component_id": item.component_id,
            "supplier_risk": item.supplier_risk,
            "package_signature_status": item.package_signature_status,
            "provenance_availability": item.provenance_availability,
            "supporting_evidence_id": item.supporting_evidence_id,
        }
        for item in query.all()
    ]

@router.get("/intelligence/osv")
def osv_intelligence(ecosystem: str, name: str, version: str):
    client = AdvisoryClient()
    result = client.osv_for_component(ecosystem, name, version)
    return {
        "source": "OSV",
        "status": "Unavailable" if result.get("_status") == "Unavailable" else "Available",
        "data": result,
        "fetched_at": datetime.utcnow().isoformat(),
        "cache_ttl_seconds": client.cache_ttl_seconds,
    }

@router.get("/intelligence/epss")
def epss_intelligence(cve: str):
    client = AdvisoryClient()
    result = client.epss_for_cve(cve)
    data = result.get("data", []) if isinstance(result, dict) else []
    return {
        "source": "FIRST EPSS",
        "status": "Unavailable" if result.get("_status") == "Unavailable" else "Available",
        "data": data,
        "fetched_at": datetime.utcnow().isoformat(),
        "cache_ttl_seconds": client.cache_ttl_seconds,
    }

@router.get("/intelligence/kev")
def kev_intelligence():
    client = AdvisoryClient()
    result = client.cisa_kev()
    return {
        "source": "CISA KEV",
        "status": "Unavailable" if result.get("_status") == "Unavailable" else "Available",
        "vulnerabilities": result.get("vulnerabilities", []),
        "fetched_at": datetime.utcnow().isoformat(),
        "cache_ttl_seconds": client.cache_ttl_seconds,
    }
