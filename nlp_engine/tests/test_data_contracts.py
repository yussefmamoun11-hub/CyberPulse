import pytest
from pydantic import ValidationError

from nlp_engine.context.schema import (
    ConversationContext,
    ConversationMessage,
)
from nlp_engine.matching.schema import (
    SoftwareComponent,
    VulnerabilityMatchInput,
    VulnerabilityMatchResult,
)
from nlp_engine.ner.schema import EntityMention, NERResult
from nlp_engine.relation_extraction.schema import (
    ExtractedRelation,
    RelationExtractionResult,
)


def test_entity_mention_valid():
    entity = EntityMention(
        entity_id="entity-1",
        text="OpenSSH",
        entity_type="Software",
        start_char=10,
        end_char=17,
        confidence=0.95,
    )
    assert entity.end_char > entity.start_char


def test_entity_mention_rejects_invalid_offsets():
    with pytest.raises(ValidationError):
        EntityMention(
            entity_id="entity-1",
            text="OpenSSH",
            entity_type="Software",
            start_char=17,
            end_char=10,
            confidence=0.95,
        )


def test_ner_result_valid():
    result = NERResult(
        text="OpenSSH is installed",
        model_name="cyberner-baseline",
        entities=[],
    )
    assert result.entities == []


def test_relation_contract_valid():
    relation = ExtractedRelation(
        relation_id="rel-1",
        subject_entity_id="entity-1",
        relation_type="uses",
        object_entity_id="entity-2",
        confidence=0.88,
        evidence="The threat actor uses this malware.",
    )
    result = RelationExtractionResult(
        text="The threat actor uses this malware.",
        model_name="relation-baseline",
        relations=[relation],
    )
    assert result.relations[0].relation_type == "uses"


def test_conversation_context_valid():
    context = ConversationContext(
        conversation_id="conversation-1",
        messages=[
            ConversationMessage(
                role="user",
                content="Check this CVE",
            ),
            ConversationMessage(
                role="assistant",
                content="Please provide the affected product version.",
            ),
        ],
        active_entities=["CVE-2024-1234"],
    )
    assert len(context.messages) == 2


def test_conversation_rejects_invalid_role():
    with pytest.raises(ValidationError):
        ConversationMessage(role="unknown", content="Hello")


def test_vulnerability_match_input_valid():
    request = VulnerabilityMatchInput(
        components=[
            SoftwareComponent(
                product_name="OpenSSH",
                vendor="OpenBSD",
                version="9.0",
                ecosystem="Linux",
            )
        ],
        vulnerability_ids=["CVE-2024-1234"],
    )
    assert request.components[0].product_name == "OpenSSH"


def test_vulnerability_match_rejects_empty_components():
    with pytest.raises(ValidationError):
        VulnerabilityMatchInput(
            components=[],
            vulnerability_ids=["CVE-2024-1234"],
        )


def test_vulnerability_match_result_supports_unknown():
    result = VulnerabilityMatchResult(
        vulnerability_id="CVE-2024-1234",
        component=SoftwareComponent(
            product_name="OpenSSH",
            version="9.0",
        ),
        status="unknown",
        confidence=0.2,
        evidence=[],
        explanation="Insufficient version applicability evidence.",
    )
    assert result.status == "unknown"


def test_vulnerability_match_rejects_invalid_confidence():
    with pytest.raises(ValidationError):
        VulnerabilityMatchResult(
            vulnerability_id="CVE-2024-1234",
            component=SoftwareComponent(
                product_name="OpenSSH",
                version="9.0",
            ),
            status="affected",
            confidence=1.5,
            explanation="Invalid confidence.",
        )
