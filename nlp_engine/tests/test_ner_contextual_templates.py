from nlp_engine.ner.trained_model import TrainedCyberNER


def test_contextual_rule_extracts_unseen_software_without_literal_alias():
    text = "Installed software component: Contoso Secure Gateway;"
    result = TrainedCyberNER.load().predict(text)
    hits = [item for item in result.entities if item.entity_type == "SOFTWARE"]
    assert len(hits) == 1
    assert hits[0].text == "Contoso Secure Gateway"
    assert text[hits[0].start_char:hits[0].end_char] == hits[0].text


def test_contextual_rule_extracts_unseen_vendor_without_literal_alias():
    text = "Software vendor: Example Security Labs;"
    result = TrainedCyberNER.load().predict(text)
    hits = [item for item in result.entities if item.entity_type == "VENDOR"]
    assert len(hits) == 1
    assert hits[0].text == "Example Security Labs"
