"""Covers all seven explicit relation patterns without needing a trained model artifact."""

import numpy as np
import pytest

from nlp_engine.ner.schema import EntityMention, NERResult
from nlp_engine.relation_extraction.trained_model import (
    NO_RELATION,
    REQUIRED_RELATIONS,
    TrainedRelationExtractor,
)


class NoRelationClassifier:
    """Stub only for the learned fallback; explicit lexical rules run first."""

    classes_ = np.array(sorted(REQUIRED_RELATIONS | {NO_RELATION}))

    def predict_proba(self, features):
        row = np.zeros(len(self.classes_), dtype=float)
        row[list(self.classes_).index(NO_RELATION)] = 1.0
        return np.tile(row, (len(features), 1))


def make_entities(text, mentions):
    entities = []
    for index, (value, entity_type) in enumerate(mentions, start=1):
        start = text.index(value)
        entities.append(
            EntityMention(
                entity_id=f"e{index}",
                text=value,
                entity_type=entity_type,
                start_char=start,
                end_char=start + len(value),
                confidence=1.0,
            )
        )
    return NERResult(text=text, entities=entities, model_name="fixture-ner")


CASES = [
    (
        "OpenSSH is vulnerable to CVE-2026-12345.",
        [("OpenSSH", "SOFTWARE"), ("CVE-2026-12345", "CVE")],
        "PRODUCT_AFFECTED_BY_VULNERABILITY",
        "e1",
        "e2",
    ),
    (
        "CVE-2026-12345 affects version 9.0.",
        [("CVE-2026-12345", "CVE"), ("9.0", "VERSION")],
        "VULNERABILITY_AFFECTS_VERSION",
        "e1",
        "e2",
    ),
    (
        "OpenSSH runs version 9.0.",
        [("OpenSSH", "SOFTWARE"), ("9.0", "VERSION")],
        "COMPONENT_HAS_VERSION",
        "e1",
        "e2",
    ),
    (
        "Asset web-prod-01 contains OpenSSH.",
        [("web-prod-01", "ASSET"), ("OpenSSH", "SOFTWARE")],
        "ASSET_CONTAINS_COMPONENT",
        "e1",
        "e2",
    ),
    (
        "Microsoft publishes Exchange Server.",
        [("Microsoft", "VENDOR"), ("Exchange Server", "PRODUCT")],
        "VENDOR_PUBLISHES_PRODUCT",
        "e1",
        "e2",
    ),
    (
        "Advisory GHSA-abcd-1234-efgh describes CVE-2026-12345.",
        [("GHSA-abcd-1234-efgh", "ADVISORY"), ("CVE-2026-12345", "CVE")],
        "ADVISORY_DESCRIBES_VULNERABILITY",
        "e1",
        "e2",
    ),
    (
        "Finding FND-1001 was detected on asset web-prod-01.",
        [("FND-1001", "FINDING"), ("web-prod-01", "ASSET")],
        "FINDING_RELATES_TO_ASSET",
        "e1",
        "e2",
    ),
]


@pytest.mark.parametrize("text,mentions,relation_type,subject_id,object_id", CASES)
def test_each_day2_relation_has_directed_ids_and_sentence_evidence(
    text, mentions, relation_type, subject_id, object_id
):
    extractor = TrainedRelationExtractor(NoRelationClassifier())
    result = extractor.predict(text, make_entities(text, mentions))
    assert len(result.relations) == 1
    relation = result.relations[0]
    assert relation.relation_type == relation_type
    assert relation.subject_entity_id == subject_id
    assert relation.object_entity_id == object_id
    assert relation.evidence == text
    assert relation.confidence >= 0.95


def test_no_relation_is_emitted_without_an_explicit_cue():
    text = "OpenSSH and CVE-2026-12345 appear in the same inventory export."
    extractor = TrainedRelationExtractor(NoRelationClassifier())
    result = extractor.predict(
        text,
        make_entities(text, [("OpenSSH", "SOFTWARE"), ("CVE-2026-12345", "CVE")]),
    )
    assert result.relations == []


def test_rejects_ner_result_for_different_text():
    extractor = TrainedRelationExtractor(NoRelationClassifier())
    with pytest.raises(ValueError, match="match exactly"):
        extractor.predict("different text", make_entities("OpenSSH", [("OpenSSH", "SOFTWARE")]))
