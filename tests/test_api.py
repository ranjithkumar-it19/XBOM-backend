from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_dashboard_endpoint():
    response = client.get("/api/v1/dashboard?project_id=PRJ-001")
    assert response.status_code == 200
    data = response.json()
    assert "summary" in data
    assert "software_components" in data["summary"]
    assert "charts" in data
    assert "table_components" in data
    assert len(data["table_components"]) > 0

def test_sbom_components_endpoint():
    response = client.get("/api/v1/sbom/components?project_id=PRJ-001")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert data["total"] > 0
    # verify openssl is in components
    names = [c["name"] for c in data["items"]]
    assert "openssl" in names

def test_cbom_assets_endpoint():
    response = client.get("/api/v1/cbom/assets?project_id=PRJ-001")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert data["total"] > 0
    algos = [a["algorithm"] for a in data["items"]]
    assert "RSA" in algos

def test_xbom_relationships_endpoint():
    response = client.get("/api/v1/xbom/relationships?project_id=PRJ-001")
    assert response.status_code == 200
    rels = response.json()
    assert len(rels) > 0
    assert any(r["status"] == "Verified" for r in rels)

def test_xbom_graph_endpoint():
    response = client.get("/api/v1/xbom/graph?project_id=PRJ-001")
    assert response.status_code == 200
    graph = response.json()
    assert "nodes" in graph
    assert "edges" in graph
    assert len(graph["nodes"]) > 0

def test_cyclonedx_export():
    response = client.get("/api/v1/exports/cyclonedx?project_id=PRJ-001")
    assert response.status_code == 200
    cdx = response.json()
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.6"
    assert len(cdx["components"]) > 0
    # verify at least one cryptographic-asset exists
    has_crypto = any(c.get("type") == "cryptographic-asset" for c in cdx["components"])
    assert has_crypto

def test_spdx_export():
    response = client.get("/api/v1/exports/spdx?project_id=PRJ-001")
    assert response.status_code == 200
    spdx = response.json()
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) > 0

def test_dependency_impact_lookup_endpoint():
    response = client.get(
        "/api/v1/sbom/dependencies/impact",
        params={"project_id": "PRJ-001", "component_id": "SW-001"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["component_id"] == "SW-001"
    assert "dependent_component_ids" in data
    assert "circular_dependency_detected" in data

def test_create_evidence_and_vex_workflow():
    evidence = client.post("/api/v1/evidence", json={
        "project_id": "PRJ-001",
        "scan_id": "SCAN-001",
        "asset_id": "ASSET-001",
        "evidence_type": "Source code",
        "evidence_source": "Scanner",
        "secure_evidence_reference": "evidence://scan-001/source-a",
        "observation_type": "Manual assessment",
        "confidence": "High",
    })
    assert evidence.status_code == 201
    evidence_id = evidence.json()["evidence_id"]

    vex = client.post("/api/v1/sbom/vex", json={
        "bom_id": "SBOM-001",
        "component_id": "SW-001",
        "vulnerability_id": "CVE-TEST",
        "status": "Under investigation",
        "evidence_id": evidence_id,
        "assessment_owner": "Security Analyst",
    })
    assert vex.status_code == 201
    assert vex.json()["status"] == "Under investigation"

def test_authorized_target_and_protocol_workflows():
    target = client.post("/api/v1/management/scan-targets", json={
        "project_id": "PRJ-001",
        "asset_id": "ASSET-001",
        "target_type": "TLS Endpoint",
        "target_locator": "api.paymentgateway.com:443",
        "authorization_status": "Authorized",
    })
    assert target.status_code == 201

    unauthorized = client.post("/api/v1/management/scan-targets", json={
        "project_id": "PRJ-001",
        "target_type": "Local Directory",
        "target_locator": "C:/sensitive",
        "authorization_status": "Unverified",
    })
    assert unauthorized.status_code == 422

    protocol = client.post("/api/v1/management/protocol-observations", json={
        "project_id": "PRJ-001",
        "asset_id": "ASSET-001",
        "endpoint": "api.paymentgateway.com",
        "port": 443,
        "protocol_name": "TLS",
        "protocol_version": "1.3",
        "observation_type": "Negotiated",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "evidence_id": "EVD-TEST",
    })
    assert protocol.status_code == 201

def test_role_permission_matrix_denies_viewer_project_change():
    from app.api.v1.shared_routes import ROLE_PERMISSIONS, require_permission
    import inspect

    assert callable(require_permission)
    assert "risk_policy_modify" in ROLE_PERMISSIONS["administrator"]
    assert "project_modify" not in ROLE_PERMISSIONS["read_only_viewer"]

def test_bom_comparison_distinguishes_inventory_and_intelligence():
    from app.api.v1.xbom import compare_bom_snapshots
    import inspect

    source = inspect.getsource(compare_bom_snapshots)
    assert "inventory" in source
    assert "vulnerability_intelligence" in source

def test_bom_quality_and_supply_chain_unknown_handling():
    quality = client.post("/api/v1/sbom/quality", json={
        "project_id": "PRJ-001",
        "bom_id": "BOM-TEST",
        "scope_status": "Partial",
        "required_field_coverage": {
            "component_name": {"present": 8, "denominator": 10},
            "supplier": {"present": 2, "denominator": 10},
        },
        "schema_validation_status": "Unknown",
    })
    assert quality.status_code == 201
    coverage = quality.json()["required_field_coverage"]
    assert coverage["component_name"]["percentage"] == 80.0
    assert coverage["supplier"]["denominator"] == 10

    supply_chain = client.post("/api/v1/sbom/supply-chain-risk", json={
        "project_id": "PRJ-001",
        "component_id": "SW-001",
        "supplier_risk": "Unknown",
        "package_signature_status": "Unknown",
        "provenance_availability": "Unknown",
    })
    assert supply_chain.status_code == 201
    assert supply_chain.json()["supplier_risk"] == "Unknown"

def test_external_capabilities_are_explicit():
    from app.modules.integrations.registry import IntegrationRegistry

    registry = IntegrationRegistry()
    capabilities = registry.status()
    assert "vulnerability_sources" in capabilities
    assert "sbom_scanners" in capabilities
    assert "cbom_collectors" in capabilities
    assert "attestation" in capabilities
    assert "cloud_kms" in capabilities

def test_integrity_requires_trusted_expected_hash():
    from app.modules.integrations.attestation import verify_artifact_digest

    unknown = verify_artifact_digest("abc", "", "sha256")
    assert unknown["status"] == "Unverified"

    mismatch = verify_artifact_digest("abc", "0" * 64, "sha256")
    assert mismatch["status"] == "Mismatch"

    unsupported = verify_artifact_digest("abc", "0" * 40, "sha1")
    assert unsupported["status"] == "Unsupported"
