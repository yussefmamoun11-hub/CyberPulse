"""Train and save the initial cybersecurity intent classifier."""

from pathlib import Path

from nlp_engine.intent.classifier import CyberIntentClassifier

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "nlp_engine" / "datasets" / "intent_seed.csv"
OUTPUT = ROOT / "nlp_engine" / "models" / "intent_classifier.joblib"


def main() -> None:
    classifier = CyberIntentClassifier()
    classifier.fit_csv(DATASET)
    classifier.save(OUTPUT)

    print("Intent classifier training completed.")
    print(f"Dataset: {DATASET}")
    print(f"Model: {OUTPUT}")

    examples = [
        "My server may be affected by a known CVE",
        "I detected suspicious activity on an endpoint",
        "Tell me about the latest threat actor campaigns",
        "How can I harden my Linux server?",
        "What is the purpose of a SIEM platform?",
    ]

    print("\nSample predictions:")
    for example in examples:
        result = classifier.predict(example)
        print(
            f"- {example}\n"
            f"  Intent: {result['intent']} | "
            f"Confidence: {result['confidence']:.3f}"
        )


if __name__ == "__main__":
    main()
