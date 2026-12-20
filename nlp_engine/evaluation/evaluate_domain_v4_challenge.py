from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import joblib
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "nlp_engine/datasets/domain_v4_hard_challenge.csv"
TRAINING = ROOT / "nlp_engine/datasets/domain_v4.csv"
MODEL = ROOT / "nlp_engine/models/domain_v4.joblib"
CONFIG = ROOT / "nlp_engine/models/domain_v4_config.json"
OUTPUT = ROOT / "nlp_engine/evaluation/domain_v4_hard_challenge_evaluation.json"

CLASSES = ["CYBERSECURITY", "OUT_OF_DOMAIN"]


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().casefold())


def load_rows(path: Path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def main():
    for path in (DATASET, TRAINING, MODEL, CONFIG):
        if not path.is_file():
            raise FileNotFoundError(path)

    raw_bytes = DATASET.read_bytes()
    rows = load_rows(DATASET)
    training_rows = load_rows(TRAINING)

    if len(rows) != 40:
        raise ValueError(f"Expected 40 challenge examples, got {len(rows)}")

    if any(not r.get("text", "").strip() for r in rows):
        raise ValueError("Challenge contains empty text.")

    if any(r.get("label") not in CLASSES for r in rows):
        raise ValueError("Challenge contains an unexpected label.")

    distribution = Counter(r["label"] for r in rows)
    if distribution != Counter({"CYBERSECURITY": 20, "OUT_OF_DOMAIN": 20}):
        raise ValueError(f"Challenge is not balanced: {dict(distribution)}")

    challenge_texts = [normalize(r["text"]) for r in rows]
    if len(set(challenge_texts)) != len(challenge_texts):
        raise ValueError("Duplicate challenge texts detected.")

    training_texts = {
        normalize(r["text"]) for r in training_rows
    }
    overlap = set(challenge_texts) & training_texts
    if overlap:
        raise ValueError(
            f"Challenge overlaps with training data: {len(overlap)} texts"
        )

    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    threshold = float(config["decision_threshold"])
    pipeline = joblib.load(MODEL)

    model_classes = [str(c) for c in pipeline.classes_]
    if set(model_classes) != set(CLASSES):
        raise ValueError(f"Unexpected model classes: {model_classes}")

    positive_index = model_classes.index("CYBERSECURITY")
    expected = []
    predicted = []
    results = []

    for row in rows:
        text = row["text"]
        actual = row["label"]
        probabilities = pipeline.predict_proba([text])[0]
        cyber_probability = float(probabilities[positive_index])
        prediction = (
            "CYBERSECURITY"
            if cyber_probability >= threshold
            else "OUT_OF_DOMAIN"
        )

        expected.append(actual)
        predicted.append(prediction)
        results.append({
            "text": text,
            "scenario_id": row["scenario_id"],
            "expected": actual,
            "predicted": prediction,
            "correct": actual == prediction,
            "cybersecurity_probability": round(cyber_probability, 6),
            "decision_source": "model",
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

    errors = [r for r in results if not r["correct"]]
    matrix = confusion_matrix(
        expected, predicted, labels=CLASSES
    ).tolist()

    output = {
        "version": "DOMAIN_V4_HARD_CHALLENGE",
        "model_artifact": str(MODEL.relative_to(ROOT)),
        "config_artifact": str(CONFIG.relative_to(ROOT)),
        "examples": len(rows),
        "dataset": str(DATASET.relative_to(ROOT)),
        "dataset_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "class_distribution": dict(distribution),
        "training_overlap_count": len(overlap),
        "threshold": threshold,
        "accuracy": float(accuracy_score(expected, predicted)),
        "precision_macro": float(precision),
        "recall_macro": float(recall),
        "macro_f1": float(f1),
        "classification_report": report,
        "confusion_matrix": matrix,
        "class_order": CLASSES,
        "decision_sources": {"model": len(rows)},
        "errors_count": len(errors),
        "errors": errors,
        "predictions": results,
        "note": (
            "Independent authored challenge evaluated directly against the "
            "V4 model artifact. Not used for training, threshold tuning, "
            "or modification of the frozen V4 test set."
        ),
    }

    OUTPUT.write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("========== DOMAIN V4 HARD CHALLENGE ==========")
    print("Examples:", len(rows))
    print("Class distribution:", dict(distribution))
    print("Training overlap:", len(overlap))
    print(f"Accuracy:        {output['accuracy']:.4f}")
    print(f"Macro Precision: {precision:.4f}")
    print(f"Macro Recall:    {recall:.4f}")
    print(f"Macro F1:        {f1:.4f}")
    print("Errors:", len(errors))

    print("\n========== CONFUSION MATRIX ==========")
    print("Rows: actual | Columns: predicted")
    print("Class order:", CLASSES)
    for row in matrix:
        print(row)

    print("\n========== MISCLASSIFICATIONS ==========")
    if not errors:
        print("No errors.")
    for item in errors:
        print(
            f"EXPECTED={item['expected']} "
            f"PREDICTED={item['predicted']} "
            f"CONF={item['cybersecurity_probability']:.4f}"
        )
        print(item["text"])
        print()

    print("Dataset SHA256:", output["dataset_sha256"])
    print("Report saved:", OUTPUT.relative_to(ROOT))


if __name__ == "__main__":
    main()
