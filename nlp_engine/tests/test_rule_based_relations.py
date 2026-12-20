from nlp_engine.ner.rule_based import RuleBasedNER
from nlp_engine.relation_extraction.rule_based import RuleBasedRelationExtractor


def test_extracts_explicit_software_cve_relation():
    text = "OpenSSH is vulnerable to CVE-2024-12345."
    ner = RuleBasedNER().predict(text)
    result = RuleBasedRelationExtractor().predict(text, ner)
    assert len(result.relations) == 1
    relation = result.relations[0]
    assert relation.relation_type == "affected_by"
    assert ner.entities[0].entity_id == relation.subject_entity_id
    assert relation.evidence == text


def test_does_not_invent_relation_without_lexical_cue():
    text = "OpenSSH CVE-2024-12345."
    ner = RuleBasedNER().predict(text)
    result = RuleBasedRelationExtractor().predict(text, ner)
    assert result.relations == []


def test_rejects_mismatched_input():
    import pytest

    ner = RuleBasedNER().predict("OpenSSH")
    with pytest.raises(ValueError, match="match exactly"):
        RuleBasedRelationExtractor().predict("Different text", ner)
