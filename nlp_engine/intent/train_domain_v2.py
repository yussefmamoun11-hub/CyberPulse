from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

ROOT = Path(__file__).resolve().parents[2]

DATASET = ROOT / "nlp_engine/datasets/domain_v2.csv"
MODEL = ROOT / "nlp_engine/models/domain_v2.joblib"
CONFIG = ROOT / "nlp_engine/models/domain_v2_config.json"
REPORT = ROOT / "nlp_engine/evaluation/domain_v2_evaluation.json"
MANIFEST = ROOT / "nlp_engine/evaluation/domain_v2_test_manifest.json"

CYBER = "CYBERSECURITY"
OOD = "OUT_OF_DOMAIN"
CLASS_ORDER = [CYBER, OOD]
SEED = 2033


def load_dataset():
    with DATASET.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    required = {"text", "label", "source_intent"}
    if not rows or not required.issubset(rows[0]):
        raise ValueError("Invalid Domain V2 dataset schema")

    if len(rows) != 540:
        raise ValueError(f"Expected 540 examples, got {len(rows)}")

    counts = Counter(row["label"] for row in rows)
    if counts != {CYBER: 270, OOD: 270}:
        raise ValueError(f"Unexpected class distribution: {counts}")

    normalized = [
        " ".join(row["text"].casefold().split())
        for row in rows
    ]
    if len(normalized) != len(set(normalized)):
        raise ValueError("Duplicate examples detected")

    return rows


def main():
    rows = load_dataset()

    texts = [row["text"] for row in rows]
    labels = [row["label"] for row in rows]

    train_val_x, test_x, train_val_y, test_y = train_test_split(
        texts,
        labels,
        test_size=0.20,
        random_state=SEED,
        stratify=labels,
    )

    train_x, val_x, train_y, val_y = train_test_split(
        train_val_x,
        train_val_y,
        test_size=0.25,
        random_state=SEED + 1,
        stratify=train_val_y,
    )

    def records(xs, ys):
        return [{"text": x, "label": y} for x, y in zip(xs, ys)]

    split_method = (
        "stratified train_test_split: test_size=.20 seed=2033; "
        "validation_size=.25 of train_val seed=2034"
    )

    manifest = record_or_verify_manifest(
        MANIFEST,
        task="domain_v2",
        dataset_records=rows,
        train_records=records(train_x, train_y),
        validation_records=records(val_x, val_y),
        test_records=records(test_x, test_y),
        split_method=split_method,
        seed=SEED,
    )

    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                strip_accents="unicode",
                ngram_range=(1, 2),
                min_df=1,
                sublinear_tf=True,
                max_features=30000,
            ),
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=3000,
                class_weight="balanced",
                C=2.0,
                random_state=SEED,
            ),
        ),
    ])

    model.fit(train_x, train_y)

    validation_predictions = model.predict(val_x)
    test_predictions = model.predict(test_x)

    report = classification_report(
        test_y,
        test_predictions,
        labels=CLASS_ORDER,
        output_dict=True,
        zero_division=0,
    )

    result = {
        "version": "DOMAIN_V2",
        "dataset": "CyberPulse cybersecurity vs out-of-domain",
        "examples": len(rows),
        "class_distribution": dict(Counter(labels)),
        "split": {
            "train": len(train_x),
            "validation": len(val_x),
            "test": len(test_x),
        },
        "accuracy": accuracy_score(test_y, test_predictions),
        "precision_macro": precision_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "recall_macro": recall_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "macro_f1": f1_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "validation_accuracy": accuracy_score(
            val_y, validation_predictions
        ),
        "per_class": report,
        "confusion_matrix": confusion_matrix(
            test_y, test_predictions, labels=CLASS_ORDER
        ).tolist(),
        "class_order": CLASS_ORDER,
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
        "limitations": [
            "Project-authored examples; not an independent production benchmark.",
            "Three phrasings per scenario are related and are not fully independent.",
            "Class probabilities are not calibrated.",
            "The frozen test set must not be used for tuning.",
        ],
    }

    CONFIG.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL)

    CONFIG.write_text(
        json.dumps({
            "version": "DOMAIN_V2",
            "positive_label": CYBER,
            "negative_label": OOD,
            "decision_threshold": 0.5,
            "classes": CLASS_ORDER,
        }, indent=2) + "\n",
        encoding="utf-8",
    )

    REPORT.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    print("DOMAIN_V2 TRAINING COMPLETE")
    print(json.dumps({
        "examples": len(rows),
        "class_distribution": dict(Counter(labels)),
        "split": result["split"],
        "accuracy": result["accuracy"],
        "precision_macro": result["precision_macro"],
        "recall_macro": result["recall_macro"],
        "macro_f1": result["macro_f1"],
        "validation_accuracy": result["validation_accuracy"],
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
