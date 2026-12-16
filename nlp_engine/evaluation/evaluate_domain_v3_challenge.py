from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)

from nlp_engine.api.pipeline import MODEL_ID
from nlp_engine.intent.domain_classifier import DomainClassifier

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "nlp_engine/datasets/domain_v3_hard_challenge.csv"
OUTPUT = ROOT / "nlp_engine/evaluation/domain_v3_hard_challenge_evaluation.json"

CLASSES = ["CYBERSECURITY", "OUT_OF_DOMAIN"]


def main():
    raw_bytes = DATASET.read_bytes()
    dataset_hash = hashlib.sha256(raw_bytes).hexdigest()

    with DATASET.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    if not rows:
        raise ValueError("Challenge dataset is empty.")

    for index, row in enumerate(rows, start=1):
        if not row.get("text", "").strip():
            raise ValueError(f"Empty text at row {index}.")
        if row.get("label") not in CLASSES:
            raise ValueError(
                f"Unexpected label at row {index}: {row.get('label')!r}"
            )

    classifier = DomainClassifier.load()

    expected = []
    predicted = []
    results = []

    for row in rows:
        text = row["text"]
        actual = row["label"]
        result = classifier.predict(text)

        expected.append(actual)
        predicted.append(result["label"])

        results.append({
            "text": text,
            "expected": actual,
            "predicted": result["label"],
            "correct": actual == result["label"],
            "cybersecurity_probability": round(result["confidence"], 6),
            "decision_source": result["decision_source"],
            "matched_rule": result["matched_rule"],
        })

    report = classification_report(
        expected,
        predicted,
        labels=CLASSES,
        output_dict=True,
        zero_division=0,
    )

    precision, recall, f1, _ = precision_recall_fscore_support(
        expected,
        predicted,
        labels=CLASSES,
        average="macro",
        zero_division=0,
    )

    errors = [item for item in results if not item["correct"]]
    rule_counts = Counter(
        item["decision_source"] for item in results
    )
    class_distribution = dict(Counter(expected))

    output = {
        "version": "DOMAIN_V3_HARD_CHALLENGE",
        "model_id": MODEL_ID,
        "examples": len(rows),
        "dataset": str(DATASET.relative_to(ROOT)),
        "dataset_sha256": dataset_hash,
        "class_distribution": class_distribution,
        "threshold": classifier.decision_threshold,
        "accuracy": accuracy_score(expected, predicted),
        "precision_macro": float(precision),
        "recall_macro": float(recall),
        "macro_f1": float(f1),
        "classification_report": report,
        "confusion_matrix": confusion_matrix(
            expected, predicted, labels=CLASSES
        ).tolist(),
        "class_order": CLASSES,
        "decision_sources": dict(rule_counts),
        "cve_rule_matches": sum(
            item["matched_rule"] == "CVE_IDENTIFIER" for item in results
        ),
        "errors_count": len(errors),
        "errors": errors,
        "predictions": results,
        "note": (
            "Independent authored challenge. Not used for training, "
            "threshold tuning, or modification of the frozen V3 test set."
        ),
    }

    OUTPUT.write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("========== DOMAIN V3 HARD CHALLENGE ==========")
    print(f"Examples:          {len(rows)}")
    print(f"Accuracy:          {output['accuracy']:.4f}")
    print(f"Macro Precision:   {precision:.4f}")
    print(f"Macro Recall:      {recall:.4f}")
    print(f"Macro F1:          {f1:.4f}")
    print(f"Errors:            {len(errors)}")
    print(f"Decision sources:  {dict(rule_counts)}")
    print(f"CVE rule matches:  {output['cve_rule_matches']}")
    print()
    print("========== CONFUSION MATRIX ==========")
    print("Rows: actual | Columns: predicted")
    print("Class order:", CLASSES)
    for row in output["confusion_matrix"]:
        print(row)

    print()
    print("========== MISCLASSIFICATIONS ==========")
    if not errors:
        print("No errors.")
    for item in errors:
        print(
            f"EXPECTED={item['expected']} "
            f"PREDICTED={item['predicted']} "
            f"CONF={item['cybersecurity_probability']:.4f} "
            f"SOURCE={item['decision_source']}"
        )
        print(item["text"])
        print()

    print("Report saved:", OUTPUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
