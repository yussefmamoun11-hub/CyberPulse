"""Typed adapter from Yussef's NLP contracts to Basel's Backend schemas."""
from __future__ import annotations

from typing import Any

from app.schemas.chat_and_nlp import ExtractedEntity, ExtractedRelation
from app.schemas.vulnerabilities_and_findings import MatchedVulnerabilityItem


def _get(obj: Any, key: str) -> Any:
    return obj.get(key) if isinstance(obj, dict) else getattr(obj, key)


def map_ner_result(result: Any) -> list[ExtractedEntity]:
    """Map NLP NER entity offsets/types to the Backend entity schema."""
    text = _get(result, "text")
    mapped: list[ExtractedEntity] = []
    seen: set[str] = set()
    for entity in _get(result, "entities"):
        entity_id = _get(entity, "entity_id")
        if entity_id in seen:
            raise ValueError(f"Duplicate NLP entity ID: {entity_id}")
        seen.add(entity_id)
        start, end = _get(entity, "start_char"), _get(entity, "end_char")
        value = _get(entity, "text")
        if start < 0 or end <= start or end > len(text) or text[start:end] != value:
            raise ValueError(f"Invalid entity offsets/text for {entity_id}")
        mapped.append(ExtractedEntity(
            label=_get(entity, "entity_type"), value=value,
            start=start, end=end, confidence=_get(entity, "confidence"),
        ))
    return mapped


def map_relation_result(relation_result: Any, ner_result: Any) -> list[ExtractedRelation]:
    """Resolve NLP entity IDs and map relations to Backend head/relation/tail."""
    if _get(relation_result, "text") != _get(ner_result, "text"):
        raise ValueError("Relation and NER results must reference the same text")
    entities = {_get(e, "entity_id"): _get(e, "text") for e in _get(ner_result, "entities")}
    mapped: list[ExtractedRelation] = []
    for relation in _get(relation_result, "relations"):
        subject = _get(relation, "subject_entity_id")
        object_ = _get(relation, "object_entity_id")
        if subject not in entities or object_ not in entities:
            raise ValueError("Relation references an unknown NLP entity ID")
        mapped.append(ExtractedRelation(
            head=entities[subject], relation=_get(relation, "relation_type"),
            tail=entities[object_], confidence=_get(relation, "confidence"),
            evidence=_get(relation, "evidence"),
        ))
    return mapped


def map_applicability_result(
    result: Any, *, cve_id: str, title: str, severity: str,
    cvss_score: float | None = None,
) -> MatchedVulnerabilityItem:
    """Map NLP matching output without collapsing the three-state status."""
    status = _get(result, "status")
    if status not in {"affected", "not_affected", "unknown"}:
        raise ValueError(f"Unsupported applicability status: {status}")
    return MatchedVulnerabilityItem(
        cve_id=cve_id, title=title, severity=severity, cvss_score=cvss_score,
        applicability_status=status,
        is_applicable=(True if status == "affected" else
                       False if status == "not_affected" else None),
        confidence_score=_get(result, "confidence"),
        reason=_get(result, "explanation"),
    )
