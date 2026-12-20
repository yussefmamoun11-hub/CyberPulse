"""Conservative lexical relation extraction baseline.

Relations are emitted only when a supported lexical cue occurs between two
recognized entities in the same sentence. This is not a trained RE model.
"""

from __future__ import annotations

import re

from nlp_engine.inference.interfaces import validate_relation_result
from nlp_engine.ner.schema import NERResult
from nlp_engine.relation_extraction.schema import (
    ExtractedRelation,
    RelationExtractionResult,
)


class RuleBasedRelationExtractor:
    MODEL_NAME = "cyberpulse-rule-relation-v1"

    def predict(self, text: str, entities: NERResult) -> RelationExtractionResult:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Relation extraction input cannot be empty")
        if entities.text != text:
            raise ValueError("NER and relation input text must match exactly")

        relations: list[ExtractedRelation] = []
        seen: set[tuple[str, str, str]] = set()
        sentence_spans = list(re.finditer(r"[^\n]+?(?:[.!?](?=\s|$)|$)|\n+", text))
        if not sentence_spans:
            sentence_spans = [re.match(r"(?s).+", text)]  # type: ignore[list-item]

        for sentence_match in sentence_spans:
            if sentence_match is None:
                continue
            sentence_start, sentence_end = sentence_match.span()
            local = [
                e
                for e in entities.entities
                if e.start_char >= sentence_start and e.end_char <= sentence_end
            ]
            local.sort(key=lambda e: (e.start_char, e.end_char))
            for left_index, left in enumerate(local):
                for right in local[left_index + 1 :]:
                    if right.start_char - left.end_char > 100:
                        continue
                    between = text[left.end_char : right.start_char]
                    match = self._classify_pair(left, right, between)
                    if match is None:
                        continue
                    subject, relation_type, object_, confidence = match
                    key = (subject.entity_id, relation_type, object_.entity_id)
                    if key in seen:
                        continue
                    seen.add(key)
                    relations.append(
                        ExtractedRelation(
                            relation_id=f"relation-{len(relations) + 1:04d}",
                            subject_entity_id=subject.entity_id,
                            relation_type=relation_type,
                            object_entity_id=object_.entity_id,
                            confidence=confidence,
                            evidence=text[sentence_start:sentence_end].strip(),
                        )
                    )

        result = RelationExtractionResult(
            text=text, relations=relations, model_name=self.MODEL_NAME
        )
        validate_relation_result(result, entities)
        return result

    @staticmethod
    def _classify_pair(left, right, between: str):
        left_type, right_type = left.entity_type, right.entity_type
        cue = between.casefold()
        if (
            left_type == "SOFTWARE"
            and right_type == "VULNERABILITY"
            and re.search(
                r"\b(?:is\s+)?(?:affected\s+by|vulnerable\s+to|impacted\s+by|contains)\b",
                cue,
            )
        ):
            return (left, "affected_by", right, 0.88)
        if (
            left_type == "VULNERABILITY"
            and right_type == "SOFTWARE"
            and re.search(r"\b(?:affects|impacts|compromises)\b", cue)
        ):
            return (right, "affected_by", left, 0.88)
        if (
            left_type == "SOFTWARE"
            and right_type == "VERSION"
            and re.fullmatch(r"\s*(?:version\s+|v)?\s*", cue)
        ):
            return (left, "has_version", right, 0.90)
        if (
            left_type in {"SOFTWARE", "THREAT_ACTOR_OR_MALWARE"}
            and right_type in {"IP_ADDRESS", "DOMAIN", "URL"}
            and re.search(
                r"\b(?:communicates\s+with|connects\s+to|contacts|downloads\s+from|resolves\s+to)\b",
                cue,
            )
        ):
            return (left, "communicates_with", right, 0.86)
        if left_type == "THREAT_ACTOR_OR_MALWARE" and re.search(
            r"\b(?:targets|attacks|exploits)\b", cue
        ):
            return (left, "targets", right, 0.84)
        if left_type == "THREAT_ACTOR_OR_MALWARE" and re.search(
            r"\b(?:uses|leverages|executes)\b", cue
        ):
            return (left, "uses", right, 0.82)
        return None
