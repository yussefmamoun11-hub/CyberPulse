from __future__ import annotations

import spacy

from nlp_engine.ner.schema import EntityMention
from nlp_engine.ner.trained_model import TrainedCyberNER
from nlp_engine.relation_extraction.trained_model import TrainedRelationExtractor


def test_apache_log4j_is_not_swallowed_by_broad_statistical_span():
    text = "Analyze Apache Log4j 2.14.1 for CVE-2021-44228"
    ner = TrainedCyberNER(spacy.blank("en"))

    result = ner.predict(text)

    software = [item for item in result.entities if item.entity_type == "SOFTWARE"]
    cves = [item for item in result.entities if item.entity_type == "CVE"]
    assert [item.text for item in software] == ["Apache Log4j"]
    assert [item.text for item in cves] == ["CVE-2021-44228"]
    assert not any(item.text == "Analyze Apache" for item in result.entities)
    for item in result.entities:
        assert text[item.start_char : item.end_char] == item.text


def test_log4j_version_is_linked_to_software_by_adjacency():
    text = "Analyze Apache Log4j 2.14.1 for CVE-2021-44228"
    software = EntityMention(
        entity_id="software-1", text="Apache Log4j", entity_type="SOFTWARE",
        start_char=8, end_char=20, confidence=0.995,
    )
    version = EntityMention(
        entity_id="version-1", text="2.14.1", entity_type="VERSION",
        start_char=21, end_char=27, confidence=0.8,
    )
    between = text[software.end_char : version.start_char]

    relation = TrainedRelationExtractor._rule_relation(text, software, version, between)

    assert relation is not None
    assert relation[0] == "COMPONENT_HAS_VERSION"
    assert relation[1].entity_id == "software-1"
    assert relation[2].entity_id == "version-1"


def test_querying_software_for_cve_does_not_claim_it_is_affected():
    text = "Analyze Apache Log4j 2.14.1 for CVE-2021-44228"
    software = EntityMention(
        entity_id="software-1", text="Apache Log4j", entity_type="SOFTWARE",
        start_char=8, end_char=20, confidence=0.995,
    )
    cve = EntityMention(
        entity_id="cve-1", text="CVE-2021-44228", entity_type="CVE",
        start_char=32, end_char=46, confidence=0.99,
    )
    between = text[software.end_char : cve.start_char]

    relation = TrainedRelationExtractor._rule_relation(text, software, cve, between)

    assert relation is None
