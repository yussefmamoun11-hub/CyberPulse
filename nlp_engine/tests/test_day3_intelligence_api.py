from fastapi.testclient import TestClient

from nlp_engine.api.main import app

client = TestClient(app)


def test_day3_intelligence_routes_are_registered():
    # FastAPI's router internals can contain _IncludedRouter objects that do
    # not expose .path. OpenAPI is the stable public route-registration view.
    response = client.get("/openapi.json")
    assert response.status_code == 200, response.text
    paths = set(response.json().get("paths", {}))
    assert "/api/v1/intelligence/lookup" in paths
    assert "/api/v1/intelligence/assess" in paths
    assert "/api/v1/remediation/assess" in paths
    assert "/api/v1/verification/assess" in paths


def test_remediation_route_does_not_execute_an_action():
    response = client.post("/api/v1/remediation/assess", json={
        "match_status": "affected", "component": {"product_name": "demo-pkg", "version": "1.2.3", "ecosystem": "npm"},
        "vulnerability_id": "CVE-2026-0001", "evidence": []})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["recommendations"][0]["execution_status"] == "not_executed"


def test_verification_route_does_not_trust_user_report_alone():
    response = client.post("/api/v1/verification/assess", json={"remediation_reported_by_user": True})
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "needs_review"
    assert response.json()["verified"] is False
