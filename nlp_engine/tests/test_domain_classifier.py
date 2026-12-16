import pytest
from fastapi.testclient import TestClient

from nlp_engine.api.main import app
from nlp_engine.api.pipeline import MODEL_ID, build_pipeline
from nlp_engine.intent.domain_classifier import (
    CONFIG_PATH,
    MODEL_PATH,
    DomainClassifier,
)

client = TestClient(app)


def test_domain_classifier_accepts_cybersecurity_request():
    result = build_pipeline()["domain"].predict(
        "Find the details for CVE-2024-12345"
    )
    assert result["label"] == "CYBERSECURITY"
    assert result["is_cybersecurity"] is True


def test_domain_classifier_rejects_general_request():
    result = build_pipeline()["domain"].predict("What is the weather tomorrow?")
    assert result["label"] == "OUT_OF_DOMAIN"
    assert result["is_cybersecurity"] is False


def test_domain_classifier_rejects_empty_input():
    with pytest.raises(ValueError, match="cannot be empty"):
        build_pipeline()["domain"].predict("   ")


def test_inference_returns_unknown_for_general_request():
    response = client.post(
        "/api/v1/infer",
        json={
            "text": "What is the weather tomorrow?",
            "context": {
                "conversation_id": "domain-gate-ood-test",
                "messages": [],
                "active_entities": [],
                "metadata": {},
            },
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["intent"] == "UNKNOWN"


def test_domain_classifier_loads_domain_v4_artifacts():
    assert MODEL_PATH.name == "domain_v4.joblib"
    assert CONFIG_PATH.name == "domain_v4_config.json"
    assert MODEL_PATH.is_file()
    assert CONFIG_PATH.is_file()

    classifier = DomainClassifier.load()
    assert classifier.decision_threshold == 0.5
    assert set(map(str, classifier.pipeline.classes_)) == {
        "CYBERSECURITY",
        "OUT_OF_DOMAIN",
    }


def test_pipeline_model_id_identifies_domain_v4():
    assert "domain-v4" in MODEL_ID
    assert build_pipeline()["domain"].predict(
        "Investigate CVE-2024-12345"
    )["is_cybersecurity"] is True

@pytest.mark.parametrize(
    "text",
    [
        "Find the details for CVE-2024-12345",
        "Tell me about cve-2025-123456",
        "What is CVE-2024-12345 and how does it affect my server?",
    ],
)
def test_domain_classifier_accepts_canonical_cve_identifier(text):
    result = build_pipeline()["domain"].predict(text)

    assert result["is_cybersecurity"] is True
    assert result["label"] == "CYBERSECURITY"
    assert result["matched_rule"] == "CVE_IDENTIFIER"
    assert result["decision_source"] == "rule"
    assert 0.0 <= result["confidence"] <= 1.0


@pytest.mark.parametrize(
    "text",
    [
        "Find details for CVE-24-12345",
        "Find details for CVE-2024-123",
        "Find details for XCVE-2024-12345",
        "Find details for CVE-2024-12345X",
    ],
)
def test_domain_classifier_does_not_apply_cve_rule_to_noncanonical_identifiers(text):
    result = build_pipeline()["domain"].predict(text)

    assert result["matched_rule"] is None
    assert result["decision_source"] == "model"


def test_cve_rule_does_not_change_model_probability():
    classifier = build_pipeline()["domain"]
    text = "Find the details for CVE-2024-12345"

    expected = float(
        classifier.pipeline.predict_proba([text])[0][classifier.positive_index]
    )
    result = classifier.predict(text)

    assert result["confidence"] == pytest.approx(expected)
