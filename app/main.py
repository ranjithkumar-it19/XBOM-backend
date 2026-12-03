from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.database.session import Base, engine, ensure_sqlite_schema
from app.seed.seed_data import init_db

# Import all API routers
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.projects import router as projects_router
from app.api.v1.assets import router as assets_router
from app.api.v1.scans import router as scans_router
from app.api.v1.scan_connections import router as connections_router
from app.api.v1.sbom import router as sbom_router
from app.api.v1.cbom import router as cbom_router
from app.api.v1.xbom import router as xbom_router
from app.api.v1.imports import router as imports_router
from app.api.v1.exports import router as exports_router
from app.api.v1.evidence import router as evidence_router
from app.api.v1.management import router as management_router
from app.api.v1.shared_routes import (
    vendors_router, coverage_router, remediation_router,
    audit_router, auth_router
)

# Initialize database schema and seed data on startup
Base.metadata.create_all(bind=engine)
ensure_sqlite_schema()
init_db()

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise Extended Bill of Materials (X-BOM) Cybersecurity Platform API combining SBOM, CBOM, and Correlation.",
    openapi_url=f"{settings.API_V1_STR}/openapi.json"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API Routers under /api/v1
api_prefix = settings.API_V1_STR
app.include_router(auth_router, prefix=api_prefix)
app.include_router(dashboard_router, prefix=api_prefix)
app.include_router(projects_router, prefix=api_prefix)
app.include_router(assets_router, prefix=api_prefix)
app.include_router(scans_router, prefix=api_prefix)
app.include_router(connections_router, prefix=api_prefix)
app.include_router(sbom_router, prefix=api_prefix)
app.include_router(cbom_router, prefix=api_prefix)
app.include_router(xbom_router, prefix=api_prefix)
app.include_router(vendors_router, prefix=api_prefix)
app.include_router(coverage_router, prefix=api_prefix)
app.include_router(remediation_router, prefix=api_prefix)
app.include_router(imports_router, prefix=api_prefix)
app.include_router(exports_router, prefix=api_prefix)
app.include_router(audit_router, prefix=api_prefix)
app.include_router(evidence_router, prefix=api_prefix)
app.include_router(management_router, prefix=api_prefix)

@app.get("/health", tags=["System"])
def health_check():
    return {
        "status": "healthy",
        "platform": settings.PROJECT_NAME,
        "version": settings.VERSION
    }

@app.get("/", tags=["System"])
def root():
    return {
        "message": "Welcome to X-BOM Enterprise Cybersecurity Platform API",
        "docs_url": "/docs",
        "api_v1": api_prefix
    }
