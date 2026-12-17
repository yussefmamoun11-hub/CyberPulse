import pytest

from nlp_engine.intent.classifier import CyberIntentClassifier


def make_classifier():
    texts = [
        "Find details about a CVE vulnerability",
        "Check whether my software version is vulnerable",
        "Investigate suspicious activity on my computer",
        "Respond to a malware security incident",
        "Tell me about ransomware threat actors",
        "Find intelligence about malicious campaigns",
        "How can I harden my Linux server",
        "Recommend secure firewall configuration",
        "What is a Security Operations Center",
        "Explain what SIEM means",
    ]

    labels = [
        "vulnerability_lookup",
        "vulnerability_lookup",
        "incident_response",
        "incident_response",
        "threat_intelligence",
        "threat_intelligence",
        "security_best_practice",
        "security_best_practice",
        "general_cybersecurity",
        "general_cybersecurity",
    ]

    return CyberIntentClassifier().fit(texts, labels)


def test_classifier_predicts_known_intent():
    classifier = make_classifier()
    result = classifier.predict("Check this CVE vulnerability")

    assert result["intent"] == "vulnerability_lookup"
    assert 0.0 <= result["confidence"] <= 1.0


def test_classifier_predict_rejects_empty_input():
    classifier = make_classifier()

    with pytest.raises(ValueError):
        classifier.predict("")


def test_classifier_requires_training():
    classifier = CyberIntentClassifier()

    with pytest.raises(RuntimeError):
        classifier.predict("What is a CVE?")


def test_classifier_rejects_mismatched_data():
    classifier = CyberIntentClassifier()

    with pytest.raises(ValueError):
        classifier.fit(["one"], ["a", "b"])


def test_classifier_rejects_single_class():
    classifier = CyberIntentClassifier()

    with pytest.raises(ValueError):
        classifier.fit(["first", "second"], ["same", "same"])


def test_model_save_and_load(tmp_path):
    classifier = make_classifier()
    model_path = tmp_path / "intent.joblib"
    classifier.save(model_path)

    loaded = CyberIntentClassifier.load(model_path)
    result = loaded.predict("Find information about a CVE")

    assert result["intent"] == "vulnerability_lookup"


def test_fit_csv(tmp_path):
    dataset = tmp_path / "intents.csv"
    dataset.write_text(
        "text,intent\n"
        "Find a CVE,vulnerability_lookup\n"
        "Check a CVE,vulnerability_lookup\n"
        "Investigate an incident,incident_response\n"
        "Respond to an incident,incident_response\n",
        encoding="utf-8",
    )

    classifier = CyberIntentClassifier().fit_csv(dataset)
    assert classifier.predict("Find a CVE")["intent"] == "vulnerability_lookup"
