from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from typing import Optional
from app.database.session import get_db
from app.exporters.cyclonedx_exporter import export_cyclonedx_1_6
from app.exporters.spdx_exporter import export_spdx_2_3
from app.exporters.excel_exporter import generate_enterprise_excel_bom
import hashlib
import json

router = APIRouter(prefix="/exports", tags=["Export Engine"])

@router.get("/cyclonedx")
def get_cyclonedx_export(
    project_id: Optional[str] = Query("PRJ-001"),
    db: Session = Depends(get_db)
):
    cdx_doc = export_cyclonedx_1_6(project_id, db)
    return JSONResponse(
        content=cdx_doc,
        headers={"Content-Disposition": f"attachment; filename=xbom-cyclonedx-{project_id}.json"}
    )

@router.get("/spdx")
def get_spdx_export(
    project_id: Optional[str] = Query("PRJ-001"),
    db: Session = Depends(get_db)
):
    spdx_doc = export_spdx_2_3(project_id, db)
    return JSONResponse(
        content=spdx_doc,
        headers={"Content-Disposition": f"attachment; filename=xbom-spdx-{project_id}.json"}
    )

@router.get("/excel")
def get_excel_export(
    project_id: Optional[str] = Query("PRJ-001"),
    db: Session = Depends(get_db)
):
    excel_stream = generate_enterprise_excel_bom(project_id, db)
    return Response(
        content=excel_stream.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=xbom-enterprise-bom-{project_id}.xlsx"}
    )

@router.get("/json")
def get_custom_json_export(project_id: Optional[str] = Query("PRJ-001"), db: Session = Depends(get_db)):
    cdx_doc = export_cyclonedx_1_6(project_id, db)
    raw = json.dumps(cdx_doc, sort_keys=True).encode("utf-8")
    return JSONResponse(
        content={
            "format": "X-BOM custom JSON",
            "document_hash_sha256": hashlib.sha256(raw).hexdigest(),
            "document": cdx_doc,
            "standards_validation": "Not claimed",
        },
        headers={"Content-Disposition": f"attachment; filename=xbom-custom-{project_id}.json"},
    )
