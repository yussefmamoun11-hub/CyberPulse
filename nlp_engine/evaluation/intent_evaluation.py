"""Cross-validation evaluation for the initial intent classifier."""

import json
from collections import Counter
from pathlib import Path

from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from nlp_engine.intent.classifier import CyberIntentClassifier

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "nlp_engine" / "datasets" / "intent_seed.csv"
OUTPUT = ROOT / "nlp_engine" / "evaluation" / "intent_evaluation.json"


def main() -> None:
    import csv

    texts = []
    labels = []

    with DATASET.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            texts.append(row["text"].strip())
            labels.append(row["intent"].strip())

    if not texts or any(not text for text in texts):
        raise ValueError("Intent dataset is empty or contains empty text")

    counts = Counter(labels)
    if min(counts.values()) < 5:
        raise ValueError(
            "Every intent needs at least five examples for 5-fold evaluation"
        )

    classifier = CyberIntentClassifier()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    predictions = cross_val_predict(
        clone(classifier.pipeline),
        texts,
        labels,
        cv=cv,
        method="predict",
    )

    report = classification_report(
        labels,
        predictions,
        output_dict=True,
        zero_division=0,
    )

    result = {
        "evaluation_type": "5-fold stratified cross-validation",
        "dataset_type": "small bootstrap seed dataset",
        "examples": len(texts),
        "intent_distribution": dict(counts),
        "accuracy": accuracy_score(labels, predictions),
        "macro_f1": f1_score(
            labels,
            predictions,
            average="macro",
            zero_division=0,
        ),
        "classification_report": report,
        "confusion_matrix": confusion_matrix(
            labels,
            predictions,
            labels=sorted(counts),
        ).tolist(),
        "class_order": sorted(counts),
        "limitations": [
            "The seed dataset is small and manually authored.",
            "Cross-validation scores are preliminary, not production metrics.",
            "Independent external test data is still required.",
        ],
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(result, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("========== INTENT EVALUATION ==========")
    print(f"Examples: {len(texts)}")
    print(f"Accuracy: {result['accuracy']:.4f}")
    print(f"Macro F1: {result['macro_f1']:.4f}")
    print(f"Report: {OUTPUT}")


if __name__ == "__main__":
    main()
