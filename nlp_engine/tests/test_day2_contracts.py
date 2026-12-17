from fastapi.testclient import TestClient

from nlp_engine.api.main import app
from nlp_engine.api.pipeline import build_pipeline
from nlp_engine.context.schema import ConversationContext
from nlp_engine.matching.engine import (
    ApplicabilityRule,
    VulnerabilityApplicabilityMatcher,
)
from nlp_engine.matching.schema import SoftwareComponent, VulnerabilityMatchInput

client = TestClient(app)


def test_day2_intent_has_nine_required_classes_and_unknown_guard():
    classifier = build_pipeline()["intent"]
    for text, expected in [
        ("Find the details for CVE-2024-12345", "VULNERABILITY_LOOKUP"),
        ("List my registered production assets", "ASSET_INFORMATION"),
        ("Check OpenSSH 9.0 against the affected version range", "VERSION_ANALYSIS"),
        ("Find the latest APT29 threat intelligence", "THREAT_INTELLIGENCE_QUERY"),
        ("Explain network segmentation", "SECURITY_EXPLANATION"),
        ("Assess the exposure risk of this server", "RISK_ASSESSMENT"),
        ("How do I patch this vulnerable package", "REMEDIATION_REQUEST"),
        ("Verify the patch was successfully installed", "VERIFICATION_REQUEST"),
        ("Show the latest unacknowledged security alerts", "MONITORING_ALERT_QUERY"),
    ]:
        assert classifier.predict(text)["intent"] == expected
    assert classifier.predict("What is the weather tomorrow?")["intent"] == "UNKNOWN"


def test_trained_ner_returns_exact_offsets_and_required_ids():
    result = build_pipeline()["ner"].predict("OpenSSH is affected by CVE-2024-12345.")
    assert any(item.text == "OpenSSH" for item in result.entities)
    assert any(item.text == "CVE-2024-12345" for item in result.entities)
    assert len({item.entity_id for item in result.entities}) == len(result.entities)
    for item in result.entities:
        assert result.text[item.start_char : item.end_char] == item.text


def test_trained_relation_model_preserves_entity_references():
    pipeline = build_pipeline()
    text = "OpenSSH is affected by CVE-2024-12345."
    ner = pipeline["ner"].predict(text)
    relations = pipeline["relations"].predict(text, ner)
    assert any(
        item.relation_type == "PRODUCT_AFFECTED_BY_VULNERABILITY"
        for item in relations.relations
    )
    ids = {item.entity_id for item in ner.entities}
    assert all(
        item.subject_entity_id in ids and item.object_entity_id in ids
        for item in relations.relations
    )


def test_trained_relation_model_supports_no_relation():
    pipeline = build_pipeline()
    text = "OpenSSH and CVE-2024-12345 appear in the same inventory export."
    ner = pipeline["ner"].predict(text)
    relations = pipeline["relations"].predict(text, ner)
    assert relations.relations == []


def test_context_entity_carryover_and_three_turn_followup():
    context = ConversationContext(conversation_id="opaque-test")
    first = client.post(
        "/api/v1/infer",
        json={
            "text": "Analyze my Apache server",
            "context": context.model_dump(mode="json"),
        },
    )
    assert first.status_code == 200, first.text
    second = client.post(
        "/api/v1/infer",
        json={
            "text": "Is version 2.4.49 affected?",
            "context": first.json()["updated_context"],
        },
    )
    assert second.status_code == 200, second.text
    second_context = second.json()["updated_context"]
    assert "Apache" in second_context["active_entities"]
    assert "2.4.49" in second_context["active_entities"]
    third = client.post(
        "/api/v1/infer",
        json={"text": "What should I do to fix it?", "context": second_context},
    )
    assert third.status_code == 200, third.text
    assert third.json()["intent"] == "REMEDIATION_REQUEST"
    assert third.json()["updated_context"]["metadata"].get("resolved_references")


def test_context_conflict_requires_review_unless_explicitly_corrected():
    from nlp_engine.context.manager import ConversationContextManager

    manager = ConversationContextManager()
    initial = ConversationContext(
        conversation_id="opaque-conflict",
        metadata={
            "last_entities": [
                {"entity_id": "e1", "entity_type": "SOFTWARE", "text": "Apache"}
            ]
        },
    )
    conflicted = manager.update(
        initial,
        user_text="Could this be Nginx or Apache?",
        assistant_text="Please clarify which product you mean.",
        entities=[{"entity_id": "e2", "entity_type": "SOFTWARE", "text": "Nginx"}],
        intent="ASSET_INFORMATION",
        model_id="test",
        missing_information=["target product"],
    )
    assert conflicted.metadata["context_conflicts"][0]["resolution"] == "needs_review"
    assert conflicted.metadata["ambiguous_entity_types"] == ["SOFTWARE"]
    corrected = manager.update(
        conflicted,
        user_text="Correction: use Nginx instead of Apache",
        assistant_text="Using Nginx.",
        entities=[{"entity_id": "e3", "entity_type": "SOFTWARE", "text": "Nginx"}],
        intent="ASSET_INFORMATION",
        model_id="test",
    )
    assert corrected.metadata["correction_detected"] is True
    assert "SOFTWARE" not in corrected.metadata["ambiguous_entity_types"]


def test_inference_api_contract_and_opaque_id():
    text = "OpenSSH is affected by CVE-2024-12345."
    response = client.post(
        "/api/v1/infer",
        json={
            "text": text,
            "conversation_id": 123,
            "context": {
                "conversation_id": "nlp-opaque-uuid",
                "messages": [{"role": "user", "content": text}],
                "active_entities": [],
                "metadata": {},
            },
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["model_id"] == "cyberpulse-nlp-domain-v4-intent-day2-ner-day2-relations-day2"
    assert payload["updated_context"]["conversation_id"] == "nlp-opaque-uuid"
    assert payload["processing_status"] == "success"
    assert payload["reply_text"]


def test_four_state_applicability_engine():
    component = SoftwareComponent(
        product_name="OpenSSH", vendor="OpenBSD", version="9.0", ecosystem="Linux"
    )
    request = VulnerabilityMatchInput(
        components=[component], vulnerability_ids=["CVE-2024-12345"]
    )
    affected = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_start_including="8.0",
        version_end_excluding="9.5",
        status="affected",
        evidence="Vendor advisory lists versions >=8.0 and <9.5.",
        source_reference="https://vendor.example/advisory",
        confidence=0.95,
    )
    matcher = VulnerabilityApplicabilityMatcher([affected])
    assert matcher.evaluate(request)[0].status == "affected"
    outside = VulnerabilityMatchInput(
        components=[component.model_copy(update={"version": "10.0"})],
        vulnerability_ids=["CVE-2024-12345"],
    )
    assert matcher.evaluate(outside)[0].status == "unknown"
    complete = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_start_including="8.0",
        version_end_excluding="9.5",
        status="affected",
        evidence="Complete vendor affected range.",
        source_reference="https://vendor.example/advisory",
        complete_affected_range=True,
    )
    assert (
        VulnerabilityApplicabilityMatcher([complete]).evaluate(outside)[0].status
        == "not_affected"
    )
    assert (
        VulnerabilityApplicabilityMatcher([]).evaluate(request)[0].status == "unknown"
    )
    missing = VulnerabilityMatchInput(
        components=[component.model_copy(update={"version": None})],
        vulnerability_ids=["CVE-2024-12345"],
    )
    assert matcher.evaluate(missing)[0].status == "unknown"


def test_applicability_product_mismatch_is_not_treated_as_same_product():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_exact="9.0",
        status="affected",
        evidence="Explicit test rule.",
        source_reference="test-fixture://product-mismatch",
    )
    component = SoftwareComponent(
        product_name="OpenSSH Enterprise Edition",
        vendor="OpenBSD",
        version="9.0",
        ecosystem="Linux",
    )
    request = VulnerabilityMatchInput(
        components=[component], vulnerability_ids=["CVE-2024-12345"]
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "unknown"
    )


def test_applicability_vendor_mismatch_fails_closed():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_exact="9.0",
        status="affected",
        evidence="Explicit test rule.",
        source_reference="test-fixture://vendor-mismatch",
    )
    component = SoftwareComponent(
        product_name="OpenSSH", vendor="Microsoft", version="9.0", ecosystem="Linux"
    )
    request = VulnerabilityMatchInput(
        components=[component], vulnerability_ids=["CVE-2024-12345"]
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "unknown"
    )


def test_applicability_ambiguous_product_needs_review():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_exact="9.0",
        status="affected",
        evidence="Explicit test rule.",
        source_reference="test-fixture://ambiguous-product",
    )
    component = SoftwareComponent(
        product_name="OpenSShh", vendor="OpenBSD", version="9.0", ecosystem="Linux"
    )
    request = VulnerabilityMatchInput(
        components=[component], vulnerability_ids=["CVE-2024-12345"]
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "needs_review"
    )


def test_applicability_vendor_ecosystem_missing_needs_review():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_exact="9.0",
        status="affected",
        evidence="Explicit test rule.",
        source_reference="test-fixture://missing-identity",
    )
    component = SoftwareComponent(product_name="OpenSSH", version="9.0")
    request = VulnerabilityMatchInput(
        components=[component], vulnerability_ids=["CVE-2024-12345"]
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "needs_review"
    )


def test_applicability_conflicting_sources_need_review_and_preserve_evidence():
    common = {
        "vulnerability_id": "CVE-2024-12345",
        "product_name": "OpenSSH",
        "vendor": "OpenBSD",
        "ecosystem": "Linux",
        "version_exact": "9.0",
    }
    rules = [
        ApplicabilityRule(
            **common,
            status="affected",
            evidence="Source A says affected.",
            source_reference="test-fixture://source-a",
        ),
        ApplicabilityRule(
            **common,
            status="not_affected",
            evidence="Source B says not affected.",
            source_reference="test-fixture://source-b",
        ),
    ]
    request = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="OpenSSH",
                vendor="OpenBSD",
                version="9.0",
                ecosystem="Linux",
            )
        ],
        vulnerability_ids=["CVE-2024-12345"],
    )
    result = VulnerabilityApplicabilityMatcher(rules).evaluate(request)[0]
    assert result.status == "needs_review"
    assert len(result.evidence) == 2
    assert len(result.source_references) == 2


def test_applicability_explicit_not_affected_rule():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_exact="9.0",
        status="not_affected",
        evidence="Explicit source says this version is not affected.",
        source_reference="test-fixture://not-affected",
    )
    request = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="OpenSSH",
                vendor="OpenBSD",
                version="9.0",
                ecosystem="Linux",
            )
        ],
        vulnerability_ids=["CVE-2024-12345"],
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "not_affected"
    )


def test_applicability_unsupported_version_needs_review():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-12345",
        product_name="OpenSSH",
        vendor="OpenBSD",
        ecosystem="Linux",
        version_start_including="8.0",
        version_end_excluding="9.5",
        status="affected",
        evidence="Explicit test rule.",
        source_reference="test-fixture://unsupported-version",
    )
    request = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="OpenSSH",
                vendor="OpenBSD",
                version="9.0p1",
                ecosystem="Linux",
            )
        ],
        vulnerability_ids=["CVE-2024-12345"],
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "needs_review"
    )


def test_applicability_invalid_range_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="lower version bound"):
        ApplicabilityRule(
            vulnerability_id="CVE-2024-12345",
            product_name="OpenSSH",
            version_start_including="10.0",
            version_end_excluding="9.0",
            status="affected",
            evidence="Invalid fixture.",
        )


def test_semver_applicability_uses_semantic_ordering():
    rule = ApplicabilityRule(
        vulnerability_id="GHSA-test-1234-5678",
        product_name="sample-package",
        ecosystem="npm",
        version_scheme="semver",
        version_start_including="1.2.0",
        version_end_excluding="1.3.0",
        status="affected",
        evidence="Project-authored test range.",
        source_reference="test-fixture://semver",
    )
    inside = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="sample-package", version="1.2.9", ecosystem="npm"
            )
        ],
        vulnerability_ids=["GHSA-test-1234-5678"],
    )
    outside = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="sample-package", version="1.3.0", ecosystem="npm"
            )
        ],
        vulnerability_ids=["GHSA-test-1234-5678"],
    )
    matcher = VulnerabilityApplicabilityMatcher([rule])
    assert matcher.evaluate(inside)[0].status == "affected"
    assert matcher.evaluate(outside)[0].status == "unknown"


def test_native_debian_version_ordering_fails_closed():
    rule = ApplicabilityRule(
        vulnerability_id="CVE-2024-9999",
        product_name="openssl",
        vendor="OpenSSL",
        ecosystem="debian",
        version_start_including="1.1.1",
        status="affected",
        evidence="Test only.",
        source_reference="test-fixture://debian",
    )
    request = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="openssl",
                vendor="OpenSSL",
                version="1.1.1-1",
                ecosystem="debian",
            )
        ],
        vulnerability_ids=["CVE-2024-9999"],
    )
    assert (
        VulnerabilityApplicabilityMatcher([rule]).evaluate(request)[0].status
        == "needs_review"
    )


def test_unified_inference_accepts_request_scoped_advisory_evidence():
    text = "OpenSSH version 9.0 is affected by CVE-2024-12345."
    response = client.post(
        "/api/v1/infer",
        json={
            "text": text,
            "context": {
                "conversation_id": "opaque-evidence",
                "messages": [{"role": "user", "content": text}],
            },
            "matching_request": {
                "components": [
                    {
                        "product_name": "OpenSSH",
                        "vendor": "OpenBSD",
                        "version": "9.0",
                        "ecosystem": "Linux",
                    }
                ],
                "vulnerability_ids": ["CVE-2024-12345"],
            },
            "matching_rules": [
                {
                    "vulnerability_id": "CVE-2024-12345",
                    "product_name": "OpenSSH",
                    "vendor": "OpenBSD",
                    "ecosystem": "Linux",
                    "version_exact": "9.0",
                    "status": "affected",
                    "evidence": "Project-authored integration fixture.",
                    "source_reference": "test-fixture://unified-inference",
                }
            ],
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["matching_results"][0]["status"] == "affected"
    assert payload["matching_results"][0]["source_references"] == [
        "test-fixture://unified-inference"
    ]


def test_api_returns_unknown_without_matching_evidence():
    response = client.post(
        "/api/v1/match/applicability",
        json={
            "components": [{"product_name": "OpenSSH", "version": "9.0"}],
            "vulnerability_ids": ["CVE-2024-9999"],
        },
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["status"] == "unknown"
