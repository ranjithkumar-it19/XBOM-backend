from fastapi import APIRouter, Depends, HTTPException, Header, Request
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime, date, timedelta
import base64
import hashlib
import hmac
import json
import uuid
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import (
    VendorReadiness, DiscoveryCoverage, RemediationTask, AuditLog, User, RiskPolicy
)

vendors_router = APIRouter(prefix="/vendors", tags=["Vendor Readiness"])

@vendors_router.get("", response_model=List[Dict[str, Any]])
def list_vendors(db: Session = Depends(get_db)):
    vendors = db.query(VendorReadiness).all()
    return [
        {
            "id": v.id,
            "vendor": v.vendor,
            "product": v.product,
            "version": v.version,
            "dependency_type": v.dependency_type,
            "support_status": v.support_status,
            "sbom_available": v.sbom_available,
            "vex_available": v.vex_available,
            "cbom_available": v.cbom_available,
            "pqc_roadmap_status": v.pqc_roadmap_status,
            "committed_pqc_date": v.committed_pqc_date.isoformat() if v.committed_pqc_date else None,
            "pqc_clause": v.pqc_clause,
            "contact_reference": v.contact_reference
        }
        for v in vendors
    ]

coverage_router = APIRouter(prefix="/discovery-coverage", tags=["Discovery Coverage"])

@coverage_router.get("", response_model=List[Dict[str, Any]])
def list_coverage(db: Session = Depends(get_db)):
    covs = db.query(DiscoveryCoverage).all()
    if not covs:
        # Default enterprise coverage items
        return [
            {"domain": "SBOM", "target_type": "Source Repositories", "tool": "Syft / Native Scanner", "scan_status": "Covered", "coverage_gaps": "None"},
            {"domain": "SBOM", "target_type": "Container Images", "tool": "Syft / Trivy", "scan_status": "Covered", "coverage_gaps": "Runtime plugins injected post-start"},
            {"domain": "CBOM", "target_type": "TLS Network Endpoints", "tool": "Live TLS Prober", "scan_status": "Covered", "coverage_gaps": "Internal microservices without ingress"},
            {"domain": "CBOM", "target_type": "Source Cryptography AST", "tool": "Crypto Source Scanner", "scan_status": "Covered", "coverage_gaps": "Obfuscated / binary blobs"},
            {"domain": "CBOM", "target_type": "Hardware HSM / TPM", "tool": "Cloud KMS Metadata", "scan_status": "Partial", "coverage_gaps": "On-premise hardware HSMs"}
        ]
    return [
        {
            "id": c.id,
            "target_id": c.target_id,
            "domain": c.domain,
            "target_type": c.target_type,
            "locator": c.locator,
            "tool": c.tool,
            "scan_status": c.scan_status,
            "coverage_gaps": c.coverage_gaps
        }
        for c in covs
    ]

remediation_router = APIRouter(prefix="/remediation", tags=["Remediation Management"])

class RemediationCreate(BaseModel):
    title: str
    finding_type: str = "vulnerability"
    priority: str = "High"
    status: str = "Open"
    assignee: Optional[str] = "SecOps Team"
    due_date: Optional[str] = None

class RemediationUpdate(BaseModel):
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None

@remediation_router.get("", response_model=List[Dict[str, Any]])
def list_remediation_tasks(db: Session = Depends(get_db)):
    tasks = db.query(RemediationTask).all()
    if not tasks:
        defaults = [
            RemediationTask(task_id="REM-001", project_id="PRJ-001", title="Upgrade OpenSSL to 3.0.19 (Fix CVE-2023-0286)", finding_type="vulnerability", priority="Critical", status="In progress", assignee="SecOps Team", due_date=date(2026, 12, 15)),
            RemediationTask(task_id="REM-002", project_id="PRJ-001", title="Renew api.paymentgateway.com TLS Certificate", finding_type="certificate", priority="High", status="Open", assignee="Web Platform Engineering", due_date=date(2026, 12, 10)),
            RemediationTask(task_id="REM-003", project_id="PRJ-001", title="Prepare PQC Hybrid Key Exchange Pilot (ML-KEM-768)", finding_type="crypto_migration", priority="High", status="Planned", assignee="Lead Cryptographer", due_date=date(2027, 3, 31)),
        ]
        db.add_all(defaults)
        db.commit()
        tasks = db.query(RemediationTask).all()
    return [
        {
            "id": t.id,
            "task_id": t.task_id,
            "title": t.title,
            "finding_type": t.finding_type,
            "priority": t.priority,
            "status": t.status,
            "assignee": t.assignee,
            "due_date": t.due_date.isoformat() if t.due_date else None
        }
        for t in tasks
    ]

@remediation_router.post("", response_model=Dict[str, Any])
def create_remediation_task(data: RemediationCreate, db: Session = Depends(get_db)):
    task_id = f"REM-{uuid.uuid4().hex[:4].upper()}"
    parsed_due = None
    if data.due_date:
        try:
            parsed_due = date.fromisoformat(data.due_date)
        except ValueError:
            parsed_due = None
    t = RemediationTask(
        task_id=task_id,
        project_id="PRJ-001",
        title=data.title,
        finding_type=data.finding_type,
        priority=data.priority,
        status=data.status,
        assignee=data.assignee,
        due_date=parsed_due,
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    return {
        "id": t.id,
        "task_id": t.task_id,
        "title": t.title,
        "finding_type": t.finding_type,
        "priority": t.priority,
        "status": t.status,
        "assignee": t.assignee,
        "due_date": t.due_date.isoformat() if t.due_date else None,
    }

@remediation_router.patch("/{task_id}", response_model=Dict[str, Any])
def update_remediation_task(task_id: str, data: RemediationUpdate, db: Session = Depends(get_db)):
    t = db.query(RemediationTask).filter(RemediationTask.task_id == task_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Remediation task not found.")
    if data.status is not None:
        t.status = data.status
    if data.priority is not None:
        t.priority = data.priority
    if data.assignee is not None:
        t.assignee = data.assignee
    db.commit()
    return {"task_id": t.task_id, "status": t.status, "priority": t.priority, "assignee": t.assignee}

audit_router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])

@audit_router.get("", response_model=List[Dict[str, Any]])
def list_audit_logs(db: Session = Depends(get_db)):
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(50).all()
    if not logs:
        return [
            {"id": 1, "timestamp": "2026-11-26T22:45:00Z", "user_email": "admin@xbom.enterprise", "action": "SCAN_COMPLETED", "resource_type": "scan_job", "resource_id": "SCAN-001", "ip_address": "10.0.4.12"},
            {"id": 2, "timestamp": "2026-11-26T22:40:00Z", "user_email": "admin@xbom.enterprise", "action": "RELATIONSHIP_VERIFIED", "resource_type": "asset_relationship", "resource_id": "REL-001", "ip_address": "10.0.4.12"},
            {"id": 3, "timestamp": "2026-11-26T22:30:00Z", "user_email": "admin@xbom.enterprise", "action": "SCAN_LAUNCHED", "resource_type": "scan_job", "resource_id": "SCAN-001", "ip_address": "10.0.4.12"}
        ]
    return [
        {
            "id": l.id,
            "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            "user_email": l.user_email,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "ip_address": l.ip_address
        }
        for l in logs
    ]

auth_router = APIRouter(prefix="/auth", tags=["Authentication"])

ROLE_PERMISSIONS = {
    "administrator": {
        "project_modify", "asset_modify", "scan_execute", "risk_policy_modify",
        "remediation_approve", "import_export", "audit_view", "user_modify",
    },
    "security_analyst": {
        "project_modify", "asset_modify", "scan_execute", "remediation_approve",
        "import_export", "audit_view",
    },
    "developer": {"asset_modify", "scan_execute", "import_export"},
    "crypto_analyst": {
        "asset_modify", "scan_execute", "risk_policy_modify",
        "remediation_approve", "import_export", "audit_view",
    },
    "auditor": {"audit_view", "import_export"},
    "read_only_viewer": set(),
    # Backward-compatible existing seeded/demo roles
    "admin": {
        "project_modify", "asset_modify", "scan_execute", "risk_policy_modify",
        "remediation_approve", "import_export", "audit_view", "user_modify",
    },
    "analyst": {
        "project_modify", "asset_modify", "scan_execute",
        "remediation_approve", "import_export", "audit_view",
    },
    "secops": {
        "project_modify", "asset_modify", "scan_execute",
        "remediation_approve", "import_export", "audit_view",
    },
}

def require_permission(permission: str):
    def dependency(
        authorization: Optional[str] = Header(None),
        db: Session = Depends(get_db),
    ):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required.")
        payload = _decode_token(authorization.split(" ", 1)[1])
        if not payload:
            raise HTTPException(status_code=401, detail="Invalid or expired token.")
        role = str(payload.get("role", "")).lower().replace(" ", "_")
        if permission not in ROLE_PERMISSIONS.get(role, set()):
            raise HTTPException(status_code=403, detail="Permission denied.")
        return payload
    return dependency

def _hash_password(password: str) -> str:
    salt = "xbom_salt_2026"
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"pbkdf2_sha256${digest}"

def _verify_password(password: str, stored_hash: str, email: str) -> bool:
    if stored_hash.startswith("pbkdf2_sha256$"):
        return hmac.compare_digest(_hash_password(password), stored_hash)
    # Seeded admin placeholder support for initial demo login
    if email == "admin@xbom.enterprise" and password in ("admin123", "admin", "Admin@123"):
        return True
    return False

def _create_token(user: User) -> str:
    payload = {
        "sub": user.email,
        "name": user.full_name,
        "role": user.role,
        "exp": int((datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(settings.SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"

def _decode_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        b64, sig = parts
        expected_sig = hmac.new(settings.SECRET_KEY.encode(), b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
        if payload.get("exp", 0) < int(datetime.utcnow().timestamp()):
            return None
        return payload
    except Exception:
        return None

class LoginRequest(BaseModel):
    email: str = "admin@xbom.enterprise"
    password: str = "admin123"

class UserCreateRequest(BaseModel):
    email: str
    full_name: str
    password: str
    role: str = "analyst"

@auth_router.post("/login", response_model=Dict[str, Any])
def login(data: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()
    if not user or not user.is_active or not _verify_password(data.password, user.hashed_password, user.email):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = _create_token(user)
    db.add(AuditLog(
        user_email=user.email,
        action="USER_LOGIN",
        resource_type="session",
        resource_id=user.email,
        ip_address=request.client.host if request.client else "127.0.0.1",
    ))
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role
        }
    }

@auth_router.post("/register", response_model=Dict[str, Any])
def register(data: UserCreateRequest, request: Request, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(status_code=400, detail="An account with this email already exists.")
    u = User(
        email=data.email,
        full_name=data.full_name,
        hashed_password=_hash_password(data.password),
        role="analyst",
        is_active=True,
    )
    db.add(u)
    db.add(AuditLog(
        user_email=u.email,
        action="USER_REGISTERED",
        resource_type="user",
        resource_id=u.email,
        ip_address=request.client.host if request.client else "127.0.0.1",
    ))
    db.commit()
    db.refresh(u)
    token = _create_token(u)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
        },
    }

@auth_router.get("/me", response_model=Dict[str, Any])
def get_me(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated.")
    payload = _decode_token(authorization.split(" ", 1)[1])
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token.")
    user = db.query(User).filter(User.email == payload["sub"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role}

@auth_router.post("/logout", response_model=Dict[str, Any])
def logout(request: Request, authorization: Optional[str] = Header(None), db: Session = Depends(get_db)):
    email = "anonymous"
    if authorization and authorization.startswith("Bearer "):
        payload = _decode_token(authorization.split(" ", 1)[1])
        if payload:
            email = payload.get("sub", "anonymous")
    db.add(AuditLog(
        user_email=email,
        action="USER_LOGOUT",
        resource_type="session",
        resource_id=email,
        ip_address=request.client.host if request.client else "127.0.0.1",
    ))
    db.commit()
    return {"status": "logged_out"}

@auth_router.get("/users", response_model=List[Dict[str, Any]])
def list_users(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return [
        {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role, "is_active": u.is_active}
        for u in users
    ]

@auth_router.post("/users", response_model=Dict[str, Any])
def create_user(data: UserCreateRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(status_code=400, detail="User email already exists.")
    u = User(
        email=data.email,
        full_name=data.full_name,
        hashed_password=_hash_password(data.password),
        role=data.role,
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role}
