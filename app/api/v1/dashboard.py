from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from typing import Optional, Dict, Any
from collections import Counter
from app.database.session import get_db
from app.models.entities import (
    SoftwareComponent, CryptoAsset, SoftwareVulnerability,
    Certificate, AssetRelationship, Project
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("", response_model=Dict[str, Any])
def get_dashboard_metrics(
    project_id: Optional[str] = Query("PRJ-001", description="Project ID"),
    time_range: Optional[str] = Query("30d", description="Time range (e.g. 30d, 90d, 1y)"),
    db: Session = Depends(get_db)
):
    project = db.query(Project).filter(Project.id == project_id).first()
    project_name = project.name if project else project_id

    comps = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id).all()
    crypto_assets = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id).all()
    certs = db.query(Certificate).filter(Certificate.project_id == project_id).all()
    rels = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id).all()

    comp_ids = {c.sbom_id for c in comps}
    all_vulns = db.query(SoftwareVulnerability).all()
    project_vulns = [v for v in all_vulns if v.sbom_id in comp_ids]

    comp_count = len(comps)
    crypto_count = len(crypto_assets)
    vuln_count = len(project_vulns)
    cert_count = len(certs)
    expiring_certs = sum(1 for c in certs if (c.days_remaining or 999) <= 30)
    verified_rel_count = sum(1 for r in rels if r.status == "Verified")

    # Component by Type breakdown from DB
    type_colors = {
        "Library": "#2563EB",
        "Framework": "#0284C7",
        "Application": "#38BDF8",
        "Runtime": "#F59E0B",
        "Module": "#94A3B8",
    }
    type_counts = Counter((c.component_type or "Other") for c in comps)
    total_for_pct = max(comp_count, 1)
    component_types = [
        {
            "name": t,
            "count": cnt,
            "percentage": round((cnt / total_for_pct) * 100),
            "color": type_colors.get(t, "#64748B"),
        }
        for t, cnt in type_counts.most_common()
    ]
    if not component_types:
        component_types = [{"name": "None", "count": 0, "percentage": 0, "color": "#94A3B8"}]

    # Risk Distribution breakdown from DB (components + vulnerabilities)
    crit_c = sum(1 for c in comps if (c.max_open_risk or 0) >= 80)
    high_c = sum(1 for c in comps if 70 <= (c.max_open_risk or 0) < 80)
    med_c = sum(1 for c in comps if 40 <= (c.max_open_risk or 0) < 70)
    low_c = sum(1 for c in comps if (c.max_open_risk or 0) < 40)
    risk_distribution = [
        {"level": "Critical", "count": crit_c, "color": "#EF4444"},
        {"level": "High", "count": high_c, "color": "#F97316"},
        {"level": "Medium", "count": med_c, "color": "#EAB308"},
        {"level": "Low", "count": low_c, "color": "#22C55E"},
    ]

    # Map vulnerabilities and relationships per component from DB
    vulns_by_comp: Dict[str, list] = {}
    for v in project_vulns:
        vulns_by_comp.setdefault(v.sbom_id, []).append(v)

    rel_count_by_comp: Dict[str, int] = Counter(r.source_id for r in rels)

    comp_table_rows = []
    for c in comps:
        cv = vulns_by_comp.get(c.sbom_id, [])
        c_crit = sum(1 for v in cv if (v.cvss_base or 0) >= 9.0)
        c_high = sum(1 for v in cv if 7.0 <= (v.cvss_base or 0) < 9.0)
        c_med = sum(1 for v in cv if 4.0 <= (v.cvss_base or 0) < 7.0)
        comp_table_rows.append({
            "sbom_id": c.sbom_id,
            "name": c.name,
            "purl": c.purl or f"pkg:generic/{c.name}@{c.version}",
            "version": c.version,
            "type": c.component_type,
            "license": c.concluded_license or c.declared_license or "MIT",
            "vulnerabilities": {
                "critical": c_crit,
                "high": c_high,
                "medium": c_med,
                "total": len(cv) if cv else (c.open_findings or 0),
            },
            "risk_score": int(c.max_open_risk) if c.max_open_risk else 0,
            "linked_crypto_assets": rel_count_by_comp.get(c.sbom_id, 0),
            "status": c.lifecycle or "Supported",
        })

    return {
        "project_id": project_id,
        "project_name": project_name,
        "time_range": time_range,
        "summary": {
            "software_components": {
                "value": comp_count,
                "change": "+8%",
                "trend": "up",
            },
            "vulnerabilities": {
                "value": vuln_count,
                "change": "+12%",
                "trend": "up",
            },
            "crypto_assets": {
                "value": crypto_count,
                "change": "+6%",
                "trend": "up",
            },
            "expiring_certificates": {
                "value": expiring_certs,
                "badge": "≤ 30 Days",
                "trend": "neutral",
            },
            "verified_relationships": {
                "value": verified_rel_count,
                "change": "+15%",
                "trend": "up",
            },
        },
        "charts": {
            "component_by_type": component_types,
            "risk_distribution": risk_distribution,
            "hierarchy": {
                "application": project_name,
                "sbom_count": comp_count,
                "cbom_count": crypto_count,
                "xbom_verified_count": verified_rel_count,
            },
        },
        "tab_counts": {
            "components": comp_count,
            "vulnerabilities": vuln_count,
            "crypto_assets": crypto_count,
            "certificates": cert_count,
            "relationships": len(rels),
        },
        "table_components": comp_table_rows,
    }
