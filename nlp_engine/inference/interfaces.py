"""Inference interfaces and output validation for NLP components."""

from typing import Protocol

from nlp_engine.ner.schema import NERResult
from nlp_engine.relation_extraction.schema import RelationExtractionResult


class NERPredictor(Protocol):
    """Interface expected from any cybersecurity NER model."""

    def predict(self, text: str) -> NERResult:
        """Extract cybersecurity entities from text."""
        ...


class RelationExtractor(Protocol):
    """Interface expected from any relation extraction model."""

    def predict(self, text: str, entities: NERResult) -> RelationExtractionResult:
        """Extract relations between detected entities."""
        ...


def validate_ner_result(result: NERResult) -> None:
    """Validate entity offsets and text alignment."""
    if not result.text.strip():
        raise ValueError("NER input text cannot be empty")

    seen_ids = set()

    for entity in result.entities:
        if entity.entity_id in seen_ids:
            raise ValueError(f"Duplicate entity ID: {entity.entity_id}")

        seen_ids.add(entity.entity_id)

        if entity.end_char > len(result.text):
            raise ValueError(
                f"Entity {entity.entity_id} exceeds input text boundaries"
            )

        actual_text = result.text[entity.start_char:entity.end_char]

        if actual_text != entity.text:
            raise ValueError(
                f"Entity {entity.entity_id} text does not match its offsets"
            )


def validate_relation_result(
    result: RelationExtractionResult,
    entities: NERResult,
) -> None:
    """Ensure extracted relations reference known entity IDs."""
    if result.text != entities.text:
        raise ValueError("Relation and NER results must reference the same text")

    known_ids = {entity.entity_id for entity in entities.entities}
    relation_ids = set()

    for relation in result.relations:
        if relation.relation_id in relation_ids:
            raise ValueError(f"Duplicate relation ID: {relation.relation_id}")

        relation_ids.add(relation.relation_id)

        if relation.subject_entity_id not in known_ids:
            raise ValueError(
                f"Unknown subject entity: {relation.subject_entity_id}"
            )

        if relation.object_entity_id not in known_ids:
            raise ValueError(
                f"Unknown object entity: {relation.object_entity_id}"
            )
