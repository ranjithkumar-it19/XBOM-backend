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
