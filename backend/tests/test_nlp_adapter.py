from types import SimpleNamespace as NS

import pytest
from pydantic import ValidationError

from app.services.nlp_adapter import (
    map_applicability_result,
    map_conversation_context,
    map_ner_result,
    map_relation_result,
)
from app.schemas.chat_and_nlp import (
    ConversationContext,
    ExtractedEntity,
    ExtractedRelation,
)
from app.schemas.vulnerabilities_and_findings import MatchedVulnerabilityItem


def test_ner_adapter_maps_offsets_type_and_stable_entity_id():
    result = NS(
        text="Apache 2.4 is vulnerable",
        entities=[
            NS(
                entity_id="e1",
                text="Apache",
                entity_type="PRODUCT",
                start_char=0,
                end_char=6,
                confidence=0.98,
            )
        ],
    )
    mapped = map_ner_result(result)
    assert mapped[0].entity_id == "e1"
    assert mapped[0].label == "PRODUCT"
    assert mapped[0].value == "Apache"
    assert (mapped[0].start, mapped[0].end) == (0, 6)


def test_ner_adapter_rejects_invalid_offsets():
    result = NS(
        text="Apache",
        entities=[
            NS(
                entity_id="e1",
                text="wrong",
                entity_type="PRODUCT",
                start_char=0,
                end_char=5,
                confidence=0.9,
            )
        ],
    )
    with pytest.raises(ValueError, match="Invalid entity"):
        map_ner_result(result)


def test_ner_adapter_rejects_duplicate_entity_ids():
    entity = NS(
        entity_id="same",
        text="Apache",
        entity_type="PRODUCT",
        start_char=0,
        end_char=6,
        confidence=0.9,
    )
    with pytest.raises(ValueError, match="Duplicate NLP entity ID"):
        map_ner_result(NS(text="Apache", entities=[entity, entity]))


def test_ner_schema_keeps_legacy_payloads_without_entity_id():
    entity = ExtractedEntity(label="PRODUCT", value="Apache")
    assert entity.entity_id is None


def test_relation_adapter_resolves_and_preserves_entity_ids():
    ner = NS(
        text="Apache 2.4",
        entities=[
            NS(
                entity_id="a",
                text="Apache",
                entity_type="PRODUCT",
                start_char=0,
                end_char=6,
                confidence=0.9,
            ),
            NS(
                entity_id="b",
                text="2.4",
                entity_type="VERSION",
                start_char=7,
                end_char=10,
                confidence=0.9,
            ),
        ],
    )
    rel = NS(
        text="Apache 2.4",
        relations=[
            NS(
                relation_id="r1",
                subject_entity_id="a",
                relation_type="HAS_VERSION",
                object_entity_id="b",
                confidence=0.8,
                evidence="Apache 2.4",
            )
        ],
    )
    mapped = map_relation_result(rel, ner)
    assert (mapped[0].head, mapped[0].relation, mapped[0].tail) == (
        "Apache",
        "HAS_VERSION",
        "2.4",
    )
    assert mapped[0].relation_id == "r1"
    assert mapped[0].head_entity_id == "a"
    assert mapped[0].tail_entity_id == "b"
    assert mapped[0].evidence == "Apache 2.4"


def test_relation_adapter_rejects_unknown_entity_id():
    ner = NS(text="Apache", entities=[])
    rel = NS(
        text="Apache",
        relations=[
            NS(
                relation_id="r1",
                subject_entity_id="missing",
                relation_type="AFFECTS",
                object_entity_id="missing2",
                confidence=0.5,
                evidence="Apache",
            )
        ],
    )
    with pytest.raises(ValueError, match="unknown NLP entity"):
        map_relation_result(rel, ner)


def test_relation_adapter_rejects_mismatched_source_text():
    ner = NS(text="Apache", entities=[])
    rel = NS(text="nginx", relations=[])
    with pytest.raises(ValueError, match="same text"):
        map_relation_result(rel, ner)


def test_conversation_context_maps_all_nlp_fields_without_id_coercion():
    context = ConversationContext(
        nlp_conversation_id="nlp-session-abc",
        messages=[
            {"role": "user", "content": "Check Apache 2.4"},
            {"role": "assistant", "content": "I will inspect the version."},
        ],
        active_entities=["Apache", "2.4"],
        metadata={"source": "chat", "trace": "trace-01"},
    )
    mapped = map_conversation_context(context)
    assert mapped == {
        "conversation_id": "nlp-session-abc",
        "messages": [
            {"role": "user", "content": "Check Apache 2.4"},
            {"role": "assistant", "content": "I will inspect the version."},
        ],
        "active_entities": ["Apache", "2.4"],
        "metadata": {"source": "chat", "trace": "trace-01"},
    }


def test_conversation_context_requires_explicit_nlp_identifier():
    context = ConversationContext()
    with pytest.raises(ValueError, match="NLP conversation ID"):
        map_conversation_context(context)


def test_conversation_context_does_not_use_database_id_as_nlp_id():
    context = {"conversation_id": 42, "messages": [], "metadata": {}}
    with pytest.raises(ValueError, match="NLP conversation ID"):
        map_conversation_context(context)


def test_conversation_context_accepts_explicit_nlp_identifier_override():
    context = {"conversation_id": 42, "messages": []}
    mapped = map_conversation_context(
        context, nlp_conversation_id="opaque-session-id"
    )
    assert mapped["conversation_id"] == "opaque-session-id"


def test_conversation_context_rejects_invalid_message_role():
    context = {
        "nlp_conversation_id": "session-1",
        "messages": [{"role": "tool", "content": "not supported"}],
    }
    with pytest.raises(ValueError, match="Unsupported"):
        map_conversation_context(context)


@pytest.mark.parametrize(
    ("status", "legacy"),
    [
        ("affected", True),
        ("not_affected", False),
        ("unknown", None),
        ("needs_review", None),
    ],
)
def test_applicability_adapter_preserves_four_states(status, legacy):
    result = NS(status=status, confidence=0.75, explanation="Evidence review")
    mapped = map_applicability_result(
        result, cve_id="CVE-2026-0001", title="Test", severity="high"
    )
    assert mapped.applicability_status == status
    assert mapped.is_applicable is legacy


def test_legacy_boolean_payload_remains_compatible():
    item = MatchedVulnerabilityItem(
        cve_id="CVE-2026-0001",
        title="Test",
        severity="high",
        is_applicable=True,
        confidence_score=0.9,
        reason="legacy",
    )
    assert item.applicability_status == "affected"


def test_conflicting_status_and_legacy_boolean_rejected():
    with pytest.raises(ValidationError):
        MatchedVulnerabilityItem(
            cve_id="CVE-2026-0001",
            title="Test",
            severity="high",
            applicability_status="unknown",
            is_applicable=True,
            confidence_score=0.9,
            reason="conflict",
        )


def test_relation_schema_remains_compatible_with_legacy_payload():
    relation = ExtractedRelation(head="Apache", relation="AFFECTS", tail="CVE")
    assert relation.head_entity_id is None
    assert relation.tail_entity_id is None
