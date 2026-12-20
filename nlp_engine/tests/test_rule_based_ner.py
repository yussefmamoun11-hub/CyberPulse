from nlp_engine.ner.rule_based import RuleBasedNER


def test_extracts_cve_software_version_and_ip_with_exact_offsets():
    text = "OpenSSH 9.0 is vulnerable to CVE-2024-12345 at 192.0.2.10."
    result = RuleBasedNER().predict(text)
    found = {(e.entity_type, e.text) for e in result.entities}
    assert ("SOFTWARE", "OpenSSH") in found
    assert ("VERSION", "9.0") in found
    assert ("VULNERABILITY", "CVE-2024-12345") in found
    assert ("IP_ADDRESS", "192.0.2.10") in found
    for entity in result.entities:
        assert text[entity.start_char : entity.end_char] == entity.text


def test_extracts_domain_url_hash_and_mitre_id():
    text = (
        "Investigate https://example.org/path, host example.net, T1059.003 and "
        + "a" * 64
    )
    result = RuleBasedNER().predict(text)
    found = {(e.entity_type, e.text) for e in result.entities}
    assert ("URL", "https://example.org/path") in found
    assert ("DOMAIN", "example.net") in found
    assert ("MITRE_TECHNIQUE", "T1059.003") in found
    assert ("SHA256", "a" * 64) in found


def test_rejects_empty_text():
    import pytest

    with pytest.raises(ValueError):
        RuleBasedNER().predict("  ")
