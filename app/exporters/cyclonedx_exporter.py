import uuid
from datetime import datetime
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.models.entities import SoftwareComponent, CryptoAsset, AssetRelationship

def export_cyclonedx_1_6(project_id: str, db: Session) -> Dict[str, Any]:
    """
    Generates a valid CycloneDX 1.6 JSON document including both software components
    and cryptographic assets using the CycloneDX CBOM cryptoProperties extension.
    """
    components = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id).all()
    crypto_assets = db.query(CryptoAsset).filter(CryptoAsset.project_id == project_id).all()
    relationships = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id).all()

    cdx_components: List[Dict[str, Any]] = []

    # 1. Map Software Components
    for sc in components:
        comp_obj: Dict[str, Any] = {
            "bom-ref": sc.bom_ref or f"bom-ref-{sc.name}-{sc.version}",
            "type": sc.component_type.lower() if sc.component_type else "library",
            "name": sc.name,
            "version": sc.version,
            "purl": sc.purl,
            "scope": sc.dependency_scope.lower() if sc.dependency_scope else "required",
            "properties": [
                {"name": "xbom:sbom_id", "value": sc.sbom_id},
                {"name": "xbom:ecosystem", "value": sc.ecosystem},
                {"name": "xbom:cbom_link_status", "value": sc.cbom_link_status},
                {"name": "xbom:criticality", "value": sc.criticality},
                {"name": "xbom:exposure", "value": sc.exposure}
            ]
        }
        if sc.concluded_license:
            comp_obj["licenses"] = [{"license": {"id": sc.concluded_license}}]
        if sc.cpe:
            comp_obj["cpe"] = sc.cpe
        if sc.supplier:
            comp_obj["supplier"] = {"name": sc.supplier}

        cdx_components.append(comp_obj)

    # 2. Map Cryptographic Assets with CycloneDX 1.6 cryptoProperties
    for ca in crypto_assets:
        crypto_ref = f"cbom-ref-{ca.cbom_id}"
        crypto_comp: Dict[str, Any] = {
            "bom-ref": crypto_ref,
            "type": "cryptographic-asset",
            "name": f"{ca.algorithm} ({ca.crypto_asset_type})",
            "cryptoProperties": {
                "assetType": ca.crypto_asset_type.lower(),
                "algorithmProperties": {
                    "name": ca.algorithm,
                    "primitive": ca.use_case,
                    "parameterSetIdentifier": ca.key_length,
                    "executionEnvironment": ca.hosting_location
                },
                "oid": ca.cert_subject_key_id
            },
            "properties": [
                {"name": "xbom:cbom_id", "value": ca.cbom_id},
                {"name": "xbom:quantum_vulnerable", "value": ca.quantum_vulnerable},
                {"name": "xbom:hndl_exposure", "value": ca.hndl_exposure},
                {"name": "xbom:priority_score", "value": str(ca.priority_score)},
                {"name": "xbom:recommended_replacement", "value": ca.recommended_replacement or ""},
                {"name": "xbom:migration_status", "value": ca.migration_status}
            ]
        }
        if ca.cert_expiration:
            crypto_comp["cryptoProperties"]["certificateProperties"] = {
                "subjectName": ca.cert_subject_key_id,
                "issuerName": ca.trust_anchor,
                "notAfter": ca.cert_expiration.isoformat()
            }

        cdx_components.append(crypto_comp)

    # 3. Map Dependencies & Relationships
    dependencies = []
    for rel in relationships:
        dependencies.append({
            "ref": rel.source_id,
            "dependsOn": [rel.target_id]
        })

    cdx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "X-BOM Enterprise",
                        "name": "X-BOM Cyber Platform",
                        "version": "1.0.0"
                    }
                ]
            },
            "component": {
                "bom-ref": f"prj-{project_id}",
                "type": "application",
                "name": f"Project {project_id} X-BOM",
                "version": "1.0.0"
            }
        },
        "components": cdx_components,
        "dependencies": dependencies
    }
    return cdx_doc
