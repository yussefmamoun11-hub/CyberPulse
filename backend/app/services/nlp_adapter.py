"""Typed adapter from Yussef's NLP contracts to Basel's Backend schemas."""
from __future__ import annotations

from typing import Any

from app.schemas.chat_and_nlp import (
    ExtractedEntity,
    ExtractedRelation,
)
from app.schemas.vulnerabilities_and_findings import MatchedVulnerabilityItem


def _get(obj: Any, key: str) -> Any:
    return obj.get(key) if isinstance(obj, dict) else getattr(obj, key)


def _optional_get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def map_ner_result(result: Any) -> list[ExtractedEntity]:
    """Map NLP NER entities while preserving mention IDs and exact offsets."""
    original_text = _get(result, "text")
    mapped: list[ExtractedEntity] = []
    seen: set[str] = set()

    for entity in _get(result, "entities"):
        entity_id = _get(entity, "entity_id")
        if not isinstance(entity_id, str) or not entity_id.strip():
            raise ValueError("NLP entity_id must be a non-empty string")
        if entity_id in seen:
            raise ValueError(f"Duplicate NLP entity ID: {entity_id}")
        seen.add(entity_id)

        start, end = _get(entity, "start_char"), _get(entity, "end_char")
        value = _get(entity, "text")
        if (
            not isinstance(start, int)
            or not isinstance(end, int)
            or start < 0
            or end <= start
            or end > len(original_text)
            or original_text[start:end] != value
        ):
            raise ValueError(f"Invalid entity offsets/text for {entity_id}")

        mapped.append(
            ExtractedEntity(
                entity_id=entity_id,
                label=_get(entity, "entity_type"),
                value=value,
                start=start,
                end=end,
                confidence=_get(entity, "confidence"),
            )
        )
    return mapped


def map_relation_result(
    relation_result: Any, ner_result: Any
) -> list[ExtractedRelation]:
    """Map relations, preserving endpoint IDs as well as display surface text."""
    if _get(relation_result, "text") != _get(ner_result, "text"):
        raise ValueError("Relation and NER results must reference the same text")

    mapped_entities = map_ner_result(ner_result)
    entities_by_id = {
        entity.entity_id: entity.value for entity in mapped_entities
    }

    mapped: list[ExtractedRelation] = []
    for relation in _get(relation_result, "relations"):
        subject_id = _get(relation, "subject_entity_id")
        object_id = _get(relation, "object_entity_id")
        if subject_id not in entities_by_id or object_id not in entities_by_id:
            raise ValueError("Relation references an unknown NLP entity ID")

        mapped.append(
            ExtractedRelation(
                relation_id=_optional_get(relation, "relation_id"),
                head=entities_by_id[subject_id],
                relation=_get(relation, "relation_type"),
                tail=entities_by_id[object_id],
                head_entity_id=subject_id,
                tail_entity_id=object_id,
                confidence=_get(relation, "confidence"),
                evidence=_optional_get(relation, "evidence"),
            )
        )
    return mapped


def map_conversation_context(
    context: Any, *, nlp_conversation_id: str | None = None
) -> dict[str, Any]:
    """Build the NLP ConversationContext payload without coercing DB IDs.

    The NLP conversation ID must be provided explicitly, either through the
    Backend context's nlp_conversation_id field or the keyword argument.
    The persisted integer Backend conversation_id is intentionally not read.
    """
    context_id = (
        nlp_conversation_id
        if nlp_conversation_id is not None
        else _optional_get(context, "nlp_conversation_id")
    )
    if not isinstance(context_id, str) or not context_id.strip():
        raise ValueError("A non-empty NLP conversation ID must be supplied")

    messages: list[dict[str, str]] = []
    for message in _optional_get(context, "messages", []) or []:
        role = _get(message, "role")
        content = _get(message, "content")
        if role not in {"user", "assistant", "system"}:
            raise ValueError(f"Unsupported conversation message role: {role}")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Conversation message content must be non-empty")
        messages.append({"role": role, "content": content})

    active_entities = _optional_get(context, "active_entities", []) or []
    if not isinstance(active_entities, list) or any(
        not isinstance(entity, str) or not entity.strip()
        for entity in active_entities
    ):
        raise ValueError("active_entities must be a list of non-empty strings")

    metadata = _optional_get(context, "metadata", {}) or {}
    if not isinstance(metadata, dict):
        raise ValueError("Conversation metadata must be a dictionary")

    return {
        "conversation_id": context_id,
        "messages": messages,
        "active_entities": list(active_entities),
        "metadata": dict(metadata),
    }


def map_applicability_result(
    result: Any,
    *,
    cve_id: str,
    title: str,
    severity: str,
    cvss_score: float | None = None,
) -> MatchedVulnerabilityItem:
    """Map NLP matching output without collapsing the three-state status."""
    status = _get(result, "status")
    if status not in {"affected", "not_affected", "unknown", "needs_review"}:
        raise ValueError(f"Unsupported applicability status: {status}")
    return MatchedVulnerabilityItem(
        cve_id=cve_id,
        title=title,
        severity=severity,
        cvss_score=cvss_score,
        applicability_status=status,
        is_applicable=(
            True if status == "affected"
            else False if status == "not_affected"
            else None
        ),
        confidence_score=_get(result, "confidence"),
        reason=_get(result, "explanation"),
    )
