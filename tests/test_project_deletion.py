import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.v1.projects import delete_project
from app.database.session import Base
from app.models.entities import (
    Asset,
    AssetRelease,
    AuditLog,
    BomChange,
    BomComparison,
    BomDocument,
    CryptoAlgorithmReference,
    CryptoAsset,
    Deployment,
    LicenseReview,
    Project,
    ScanJob,
    SoftwareComponent,
    SoftwareDependency,
    VexAssessment,
)
from app.modules.projects.deletion import delete_project_data


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_delete_project_removes_owned_rows_and_foreign_key_descendants(db):
    db.add_all([
        Project(id="PRJ-DELETE", name="Delete me"),
        Project(id="PRJ-KEEP", name="Keep me"),
        Asset(id="ASSET-DELETE", project_id="PRJ-DELETE", name="Delete asset", category="Application"),
        Asset(id="ASSET-KEEP", project_id="PRJ-KEEP", name="Keep asset", category="Application"),
        ScanJob(
            id="SCAN-DELETE",
            project_id="PRJ-DELETE",
            asset_id="ASSET-DELETE",
            target_type="Repository",
            target_locator="https://example.com/repo",
        ),
        SoftwareComponent(
            sbom_id="SW-DELETE",
            project_id="PRJ-DELETE",
            scan_id="SCAN-DELETE",
            name="delete-component",
            version="1.0",
        ),
        SoftwareDependency(
            relationship_id="DEP-DELETE",
            project_id="PRJ-DELETE",
            source_component_id="SW-DELETE",
            target_component_id="SW-DELETE",
        ),
        CryptoAsset(
            cbom_id="CBOM-DELETE",
            project_id="PRJ-DELETE",
            asset_name="Delete crypto",
            algorithm="AES",
        ),
        AssetRelease(
            release_id="RELEASE-DELETE",
            asset_id="ASSET-DELETE",
            release_version="1.0",
        ),
        Deployment(
            deployment_id="DEPLOYMENT-DELETE",
            release_id="RELEASE-DELETE",
            asset_id="ASSET-DELETE",
            environment="Production",
        ),
        BomDocument(
            bom_id="BOM-DELETE",
            project_id="PRJ-DELETE",
            bom_type="SBOM",
            document_version="1",
            bom_format="CycloneDX",
            document_hash="hash",
            storage_reference="test://bom-delete",
        ),
        BomComparison(
            comparison_id="COMPARISON-DELETE",
            project_id="PRJ-DELETE",
            before_bom_id="BOM-DELETE",
            after_bom_id="BOM-DELETE",
        ),
        BomChange(
            comparison_id="COMPARISON-DELETE",
            change_type="added",
            entity_type="component",
            entity_id="SW-DELETE",
        ),
        LicenseReview(review_id="LICENSE-DELETE", sbom_id="SW-DELETE"),
        VexAssessment(
            vex_id="VEX-DELETE",
            bom_id="BOM-DELETE",
            component_id="SW-DELETE",
            vulnerability_id="CVE-DELETE",
            vex_status="Not affected",
        ),
        CryptoAlgorithmReference(algorithm="AES"),
        AuditLog(
            action="preserve",
            resource_type="system",
            resource_id="global",
        ),
    ])
    db.commit()

    assert delete_project_data(db, "PRJ-DELETE") is True
    db.commit()

    assert db.get(Project, "PRJ-DELETE") is None
    assert db.get(Project, "PRJ-KEEP") is not None
    assert db.get(Asset, "ASSET-DELETE") is None
    assert db.get(Asset, "ASSET-KEEP") is not None
    assert db.query(ScanJob).filter_by(id="SCAN-DELETE").count() == 0
    assert db.query(SoftwareComponent).filter_by(sbom_id="SW-DELETE").count() == 0
    assert db.query(SoftwareDependency).filter_by(relationship_id="DEP-DELETE").count() == 0
    assert db.query(CryptoAsset).filter_by(cbom_id="CBOM-DELETE").count() == 0
    assert db.query(AssetRelease).filter_by(release_id="RELEASE-DELETE").count() == 0
    assert db.query(Deployment).filter_by(deployment_id="DEPLOYMENT-DELETE").count() == 0
    assert db.query(BomDocument).filter_by(bom_id="BOM-DELETE").count() == 0
    assert db.query(BomComparison).filter_by(comparison_id="COMPARISON-DELETE").count() == 0
    assert db.query(BomChange).filter_by(entity_id="SW-DELETE").count() == 0
    assert db.query(LicenseReview).filter_by(review_id="LICENSE-DELETE").count() == 0
    assert db.query(VexAssessment).filter_by(vex_id="VEX-DELETE").count() == 0
    assert db.query(CryptoAlgorithmReference).filter_by(algorithm="AES").count() == 1
    assert db.query(AuditLog).filter_by(resource_id="global").count() == 1


def test_delete_project_data_returns_false_for_missing_project(db):
    assert delete_project_data(db, "PRJ-MISSING") is False


def test_delete_project_preserves_ambiguous_cross_project_component_references(db):
    db.add_all([
        Project(id="PRJ-DELETE", name="Delete me"),
        Project(id="PRJ-KEEP", name="Keep me"),
        SoftwareComponent(
            sbom_id="SW-SHARED",
            project_id="PRJ-DELETE",
            name="delete-component",
            version="1.0",
        ),
        SoftwareComponent(
            sbom_id="SW-SHARED",
            project_id="PRJ-KEEP",
            name="keep-component",
            version="1.0",
        ),
        LicenseReview(review_id="LICENSE-SHARED", sbom_id="SW-SHARED"),
        VexAssessment(
            vex_id="VEX-SHARED",
            bom_id="UNRESOLVED-BOM",
            component_id="SW-SHARED",
            vulnerability_id="CVE-SHARED",
            vex_status="Not affected",
        ),
    ])
    db.commit()

    assert delete_project_data(db, "PRJ-DELETE") is True
    db.commit()

    assert db.query(SoftwareComponent).filter_by(project_id="PRJ-KEEP").count() == 1
    assert db.query(LicenseReview).filter_by(review_id="LICENSE-SHARED").count() == 1
    assert db.query(VexAssessment).filter_by(vex_id="VEX-SHARED").count() == 1


def test_delete_project_endpoint_records_audit_entry(db):
    db.add(Project(id="PRJ-ENDPOINT", name="Endpoint project"))
    db.commit()

    result = delete_project("PRJ-ENDPOINT", db, {"sub": "admin@example.com"})

    assert result == {"id": "PRJ-ENDPOINT", "status": "deleted"}
    audit = db.query(AuditLog).filter_by(resource_id="PRJ-ENDPOINT").one()
    assert audit.user_email == "admin@example.com"
    assert audit.action == "delete"
    assert db.get(Project, "PRJ-ENDPOINT") is None


def test_delete_project_endpoint_returns_not_found_for_unknown_project(db):
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as error:
        delete_project("PRJ-MISSING", db, {"sub": "admin@example.com"})

    assert error.value.status_code == 404


def test_delete_project_route_requires_authentication():
    from fastapi.testclient import TestClient
    from app.main import app

    response = TestClient(app).delete("/api/v1/projects/PRJ-001")

    assert response.status_code == 401
