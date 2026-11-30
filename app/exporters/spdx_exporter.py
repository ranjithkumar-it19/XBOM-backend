import uuid
from datetime import datetime
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.models.entities import SoftwareComponent, AssetRelationship

def export_spdx_2_3(project_id: str, db: Session) -> Dict[str, Any]:
    """
    Generates a valid SPDX 2.3 JSON document representing the software component bill of materials.
    """
    components = db.query(SoftwareComponent).filter(SoftwareComponent.project_id == project_id).all()
    relationships = db.query(AssetRelationship).filter(AssetRelationship.project_id == project_id).all()

    packages: List[Dict[str, Any]] = []
    doc_spdx_id = f"SPDXRef-DOCUMENT"

    for idx, sc in enumerate(components, 1):
        pkg_spdx_id = f"SPDXRef-Package-{idx:04d}"
        packages.append({
            "SPDXID": pkg_spdx_id,
            "name": sc.name,
            "versionInfo": sc.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": sc.concluded_license or "NOASSERTION",
            "licenseDeclared": sc.declared_license or "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "supplier": f"Organization: {sc.supplier}" if sc.supplier else "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": sc.purl or f"pkg:generic/{sc.name}@{sc.version}"
                }
            ]
        })

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_spdx_id,
        "name": f"X-BOM-SPDX-{project_id}",
        "documentNamespace": f"https://xbom.enterprise/spdxdocs/{project_id}-{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: X-BOM-Cybersecurity-Platform-1.0.0"]
        },
        "packages": packages,
        "relationships": [
            {
                "spdxElementId": doc_spdx_id,
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": f"SPDXRef-Package-{idx:04d}"
            }
            for idx in range(1, len(packages) + 1)
        ]
    }
    return spdx_doc
