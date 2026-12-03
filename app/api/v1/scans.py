from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
import uuid
from datetime import datetime
from app.database.session import get_db, SessionLocal
from app.models.entities import ScanJob
from app.scanners.runner import execute_scan_job
from app.api.v1.shared_routes import require_permission
import shutil

router = APIRouter(prefix="/scans", tags=["Scan Orchestrator"])

class ScanLaunchRequest(BaseModel):
    project_id: str
    asset_id: Optional[str] = None
    target_type: str # Repository, Container, Directory, TLS Endpoint, Archive
    target_locator: str
    scan_mode: str = "xbom" # sbom, cbom, xbom
    tool: Optional[str] = "X-BOM Multi-Engine"
    connection_id: Optional[str] = None

def run_async_scan(scan_id: str):
    db = SessionLocal()
    try:
        import asyncio
        asyncio.run(execute_scan_job(scan_id, db))
    finally:
        db.close()

@router.get("", response_model=List[Dict[str, Any]])
def list_scans(
    project_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(ScanJob).order_by(ScanJob.started_at.desc())
    if project_id:
        query = query.filter(ScanJob.project_id == project_id)
    if status:
        query = query.filter(ScanJob.status == status)

    scans = query.all()
    return [
        {
            "id": s.id,
            "project_id": s.project_id,
            "asset_id": s.asset_id,
            "target_type": s.target_type,
            "target_locator": s.target_locator,
            "scan_mode": s.scan_mode,
            "tool": s.tool,
            "status": s.status,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "total_components": s.total_components,
            "total_crypto": s.total_crypto,
            "total_vulns": s.total_vulns,
            "error_message": s.error_message,
            "log_output": s.log_output
        }
        for s in scans
    ]

@router.post("", response_model=Dict[str, Any])
def launch_scan(
    data: ScanLaunchRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    actor=Depends(require_permission("scan_execute")),
):
    scanner_binaries = {
        "syft": shutil.which("syft"),
        "trivy": shutil.which("trivy"),
        "grype": shutil.which("grype"),
        "osv-scanner": shutil.which("osv-scanner"),
    }
    requested_tool = (data.tool or "").lower()
    unavailable = [
        name for name, path in scanner_binaries.items()
        if name in requested_tool and not path
    ]
    if unavailable:
        raise HTTPException(
            status_code=422,
            detail=f"Unavailable scanner capability: {', '.join(unavailable)}",
        )
    scan_id = f"SCAN-{uuid.uuid4().hex[:6].upper()}"
    job = ScanJob(
        id=scan_id,
        project_id=data.project_id,
        asset_id=data.asset_id,
        target_type=data.target_type,
        target_locator=data.target_locator,
        scan_mode=data.scan_mode,
        tool=data.tool or "X-BOM Multi-Engine",
        status="queued",
        started_at=datetime.utcnow()
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    # Trigger background scanner execution
    background_tasks.add_task(run_async_scan, scan_id)

    return {
        "scan_id": job.id,
        "status": job.status,
        "message": f"Scan job {job.id} queued successfully for {job.target_locator}."
    }

@router.get("/{scan_id}/status", response_model=Dict[str, Any])
def get_scan_status(scan_id: str, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    
    return {
        "id": job.id,
        "status": job.status,
        "total_components": job.total_components,
        "total_crypto": job.total_crypto,
        "total_vulns": job.total_vulns,
        "log_output": job.log_output,
        "error_message": job.error_message
    }

@router.post("/{scan_id}/cancel", response_model=Dict[str, Any])
def cancel_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    actor=Depends(require_permission("scan_execute")),
):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    if job.status in ("completed", "failed", "cancelled", "timed_out"):
        return {"id": job.id, "status": job.status}
    job.status = "cancelled"
    job.completed_at = datetime.utcnow()
    job.error_message = "Cancelled by authorized operator."
    db.commit()
    return {"id": job.id, "status": job.status}
