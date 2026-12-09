from types import SimpleNamespace as NS

import pytest
from pydantic import ValidationError

from app.services.nlp_adapter import (
    map_applicability_result, map_ner_result, map_relation_result,
)
from app.schemas.vulnerabilities_and_findings import MatchedVulnerabilityItem


def test_ner_adapter_maps_offsets_and_entity_type():
    result = NS(text="Apache 2.4 is vulnerable", entities=[NS(
        entity_id="e1", text="Apache", entity_type="PRODUCT",
        start_char=0, end_char=6, confidence=0.98,
    )])
    mapped = map_ner_result(result)
    assert mapped[0].label == "PRODUCT"
    assert mapped[0].value == "Apache"
    assert (mapped[0].start, mapped[0].end) == (0, 6)


def test_ner_adapter_rejects_invalid_offsets():
    result = NS(text="Apache", entities=[NS(
        entity_id="e1", text="wrong", entity_type="PRODUCT",
        start_char=0, end_char=5, confidence=0.9,
    )])
    with pytest.raises(ValueError, match="Invalid entity"):
        map_ner_result(result)


def test_relation_adapter_resolves_entity_ids():
    ner = NS(text="Apache 2.4", entities=[
        NS(entity_id="a", text="Apache", entity_type="PRODUCT", start_char=0, end_char=6, confidence=.9),
        NS(entity_id="b", text="2.4", entity_type="VERSION", start_char=7, end_char=10, confidence=.9),
    ])
    rel = NS(text="Apache 2.4", relations=[NS(
        relation_id="r1", subject_entity_id="a", relation_type="HAS_VERSION",
        object_entity_id="b", confidence=.8, evidence="Apache 2.4",
    )])
    mapped = map_relation_result(rel, ner)
    assert (mapped[0].head, mapped[0].relation, mapped[0].tail) == ("Apache", "HAS_VERSION", "2.4")
    assert mapped[0].evidence == "Apache 2.4"


def test_relation_adapter_rejects_unknown_entity_id():
    ner = NS(text="Apache", entities=[])
    rel = NS(text="Apache", relations=[NS(
        subject_entity_id="missing", relation_type="AFFECTS",
        object_entity_id="missing2", confidence=.5,
    )])
    with pytest.raises(ValueError, match="unknown NLP entity"):
        map_relation_result(rel, ner)


@pytest.mark.parametrize(("status", "legacy"), [
    ("affected", True), ("not_affected", False), ("unknown", None),
])
def test_applicability_adapter_preserves_three_states(status, legacy):
    result = NS(status=status, confidence=.75, explanation="Evidence review")
    mapped = map_applicability_result(
        result, cve_id="CVE-2026-0001", title="Test", severity="high"
    )
    assert mapped.applicability_status == status
    assert mapped.is_applicable is legacy


def test_legacy_boolean_payload_remains_compatible():
    item = MatchedVulnerabilityItem(
        cve_id="CVE-2026-0001", title="Test", severity="high",
        is_applicable=True, confidence_score=.9, reason="legacy",
    )
    assert item.applicability_status == "affected"


def test_conflicting_status_and_legacy_boolean_rejected():
    with pytest.raises(ValidationError):
        MatchedVulnerabilityItem(
            cve_id="CVE-2026-0001", title="Test", severity="high",
            applicability_status="unknown", is_applicable=True,
            confidence_score=.9, reason="conflict",
        )
