from fastapi.testclient import TestClient

from nlp_engine.api.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_inference_contract_and_opaque_conversation_id():
    text = "OpenSSH is vulnerable to CVE-2024-12345."
    response = client.post(
        "/api/v1/infer",
        json={
            "text": text,
            "conversation_id": 123,
            "context": {
                "conversation_id": "nlp-opaque-uuid",
                "messages": [{"role": "user", "content": text}],
                "active_entities": [],
                "metadata": {"source": {"system": "chat"}},
            },
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["intent"]
    assert 0 <= body["intent_confidence"] <= 1
    assert body["updated_context"]["conversation_id"] == "nlp-opaque-uuid"
    assert any(e["text"] == "CVE-2024-12345" for e in body["entities"])
    assert any(
        item["relation_type"] == "PRODUCT_AFFECTED_BY_VULNERABILITY"
        for item in body["relations"]
    )
    assert body["reply_text"]
    assert body["processing_status"] == "success"


def test_inference_rejects_missing_context_id():
    response = client.post(
        "/api/v1/infer",
        json={
            "text": "Check a CVE",
            "context": {
                "conversation_id": "",
                "messages": [],
                "active_entities": [],
                "metadata": {},
            },
        },
    )
    assert response.status_code == 422


def test_applicability_api_returns_unknown_without_evidence_rule():
    response = client.post(
        "/api/v1/match/applicability",
        json={
            "components": [
                {
                    "product_name": "OpenSSH",
                    "vendor": "OpenBSD",
                    "version": "9.0",
                    "ecosystem": "Linux",
                }
            ],
            "vulnerability_ids": ["CVE-2024-9999"],
        },
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["status"] == "unknown"
