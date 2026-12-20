from __future__ import annotations

from nlp_engine.api.main import collect_missing_information
from nlp_engine.context.manager import ConversationContextManager
from nlp_engine.context.schema import ConversationContext
from nlp_engine.matching.engine import normalize, similarity


def test_version_analysis_requires_component_and_exact_version():
    missing = collect_missing_information(
        intent="VERSION_ANALYSIS",
        entities=[{"entity_type": "VERSION", "text": "2.14.1"}],
        resolved_references=[],
    )
    assert missing == ["software, product, or asset name"]


def test_version_analysis_uses_only_explicitly_resolved_context():
    missing = collect_missing_information(
        intent="VERSION_ANALYSIS",
        entities=[],
        resolved_references=[
            {"entity_type": "SOFTWARE", "text": "Apache Log4j"},
            {"entity_type": "VERSION", "text": "2.14.1"},
        ],
    )
    assert missing == []


def test_vulnerability_lookup_requests_identifier_or_component_when_absent():
    assert collect_missing_information(
        intent="VULNERABILITY_LOOKUP", entities=[], resolved_references=[]
    ) == ["CVE, advisory, or software name"]


def test_remediation_and_verification_require_a_target():
    for intent in ("REMEDIATION_REQUEST", "VERIFICATION_REQUEST"):
        missing = collect_missing_information(
            intent=intent, entities=[], resolved_references=[]
        )
        assert len(missing) == 1
        assert "target" in missing[0]


def test_unicode_and_separator_normalization_is_stable_and_conservative():
    assert normalize("  ＯｐｅｎＳＳＨ_version-9.0  ") == "openssh version 9.0"
    assert normalize("   ") is None
    assert similarity("OpenSSH_version", "openssh-version") == 1.0
    assert similarity("Apache HTTP Server", "Apache Tomcat") < 1.0


def test_possessive_follow_up_resolves_previous_typed_entities():
    manager = ConversationContextManager()
    context = ConversationContext(
        conversation_id="follow-up-test",
        metadata={
            "last_entities": [
                {"entity_type": "SOFTWARE", "text": "Apache Log4j"},
                {"entity_type": "VERSION", "text": "2.14.1"},
            ]
        },
    )
    enriched, resolved = manager.enrich_for_intent("What about its version?", context)
    assert "SOFTWARE=Apache Log4j" in enriched
    assert "VERSION=2.14.1" in enriched
    assert len(resolved) == 2


def test_ambiguous_entity_types_are_not_reused_in_follow_ups():
    manager = ConversationContextManager()
    context = ConversationContext(
        conversation_id="ambiguous-follow-up-test",
        metadata={
            "last_entities": [
                {"entity_type": "SOFTWARE", "text": "Apache Log4j"},
                {"entity_type": "VERSION", "text": "2.14.1"},
            ],
            "ambiguous_entity_types": ["SOFTWARE"],
        },
    )
    enriched, resolved = manager.enrich_for_intent("What about its version?", context)
    assert "SOFTWARE=Apache Log4j" not in enriched
    assert all(item["entity_type"] != "SOFTWARE" for item in resolved)


def test_general_explanation_does_not_get_artificial_missing_fields():
    assert collect_missing_information(
        intent="SECURITY_EXPLANATION", entities=[], resolved_references=[]
    ) == []
