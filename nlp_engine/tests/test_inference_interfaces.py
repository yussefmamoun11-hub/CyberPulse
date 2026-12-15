import pytest

from nlp_engine.inference.interfaces import (
    validate_ner_result,
    validate_relation_result,
)
from nlp_engine.ner.schema import EntityMention, NERResult
from nlp_engine.relation_extraction.schema import (
    ExtractedRelation,
    RelationExtractionResult,
)


def sample_ner_result():
    text = "OpenSSH has a vulnerability"

    return NERResult(
        text=text,
        model_name="test-model",
        entities=[
            EntityMention(
                entity_id="entity-1",
                text="OpenSSH",
                entity_type="Software",
                start_char=0,
                end_char=7,
                confidence=0.95,
            ),
            EntityMention(
                entity_id="entity-2",
                text="vulnerability",
                entity_type="Vulnerability",
                start_char=14,
                end_char=27,
                confidence=0.90,
            ),
        ],
    )


def test_valid_ner_result():
    validate_ner_result(sample_ner_result())


def test_ner_rejects_text_offset_mismatch():
    result = sample_ner_result()
    result.entities[0].text = "Wrong"

    with pytest.raises(ValueError, match="does not match"):
        validate_ner_result(result)


def test_ner_rejects_out_of_bounds_entity():
    result = sample_ner_result()
    result.entities[0].end_char = 100

    with pytest.raises(ValueError, match="boundaries"):
        validate_ner_result(result)


def test_valid_relation_result():
    entities = sample_ner_result()

    result = RelationExtractionResult(
        text=entities.text,
        model_name="relation-test",
        relations=[
            ExtractedRelation(
                relation_id="relation-1",
                subject_entity_id="entity-1",
                relation_type="has_vulnerability",
                object_entity_id="entity-2",
                confidence=0.9,
                evidence="OpenSSH has a vulnerability",
            )
        ],
    )

    validate_relation_result(result, entities)


def test_relation_rejects_unknown_entity():
    entities = sample_ner_result()

    result = RelationExtractionResult(
        text=entities.text,
        model_name="relation-test",
        relations=[
            ExtractedRelation(
                relation_id="relation-1",
                subject_entity_id="unknown",
                relation_type="has_vulnerability",
                object_entity_id="entity-2",
                confidence=0.9,
                evidence="OpenSSH has a vulnerability",
            )
        ],
    )

    with pytest.raises(ValueError, match="Unknown subject"):
        validate_relation_result(result, entities)


def test_relation_rejects_different_input_text():
    entities = sample_ner_result()

    result = RelationExtractionResult(
        text="Different text",
        model_name="relation-test",
        relations=[],
    )

    with pytest.raises(ValueError, match="same text"):
        validate_relation_result(result, entities)
