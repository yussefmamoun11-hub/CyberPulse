from __future__ import annotations

import csv
import json
import random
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

DATASET = ROOT / "nlp_engine/datasets/intent_v2.csv"
MODEL = ROOT / "nlp_engine/models/intent_v2.joblib"
CONFIG = ROOT / "nlp_engine/models/intent_v2_config.json"
REPORT = ROOT / "nlp_engine/evaluation/intent_v2_evaluation.json"
MANIFEST = ROOT / "nlp_engine/evaluation/intent_v2_test_manifest.json"

REQUIRED_INTENTS = {
    "VULNERABILITY_LOOKUP",
    "ASSET_INFORMATION",
    "VERSION_ANALYSIS",
    "THREAT_INTELLIGENCE_QUERY",
    "SECURITY_EXPLANATION",
    "RISK_ASSESSMENT",
    "REMEDIATION_REQUEST",
    "VERIFICATION_REQUEST",
    "MONITORING_ALERT_QUERY",
}


def load_dataset():
    with DATASET.open(encoding="utf-8", newline="") as f:
        rows = [
            {
                "text": row["text"].strip(),
                "intent": row["intent"].strip(),
            }
            for row in csv.DictReader(f)
        ]

    if not rows:
        raise ValueError("V2 dataset is empty")

    if any(not row["text"] or not row["intent"] for row in rows):
        raise ValueError("V2 dataset contains empty fields")

    labels = {row["intent"] for row in rows}
    if labels != REQUIRED_INTENTS:
        raise ValueError(
            f"V2 taxonomy mismatch: missing={REQUIRED_INTENTS - labels}, "
            f"unexpected={labels - REQUIRED_INTENTS}"
        )

    normalized = [row["text"].casefold() for row in rows]
    if len(normalized) != len(set(normalized)):
        raise ValueError("Duplicate V2 text examples detected")

    return rows


def main():
    rows = load_dataset()

    counts = {}
    for row in rows:
        counts[row["intent"]] = counts.get(row["intent"], 0) + 1

    if min(counts.values()) < 30:
        raise ValueError(
            f"Insufficient examples: expected at least 30 per class: {counts}"
        )

    if len(set(counts.values())) != 1:
        raise ValueError(
            f"V2 dataset must be balanced before training: {counts}"
        )

    random.Random(2026).shuffle(rows)

    texts = [row["text"] for row in rows]
    labels = [row["intent"] for row in rows]

    train_val_x, test_x, train_val_y, test_y = train_test_split(
        texts,
        labels,
        test_size=0.20,
        random_state=2026,
        stratify=labels,
    )

    train_x, val_x, train_y, val_y = train_test_split(
        train_val_x,
        train_val_y,
        test_size=0.20,
        random_state=2027,
        stratify=train_val_y,
    )

    split_method = (
        "stratified train_test_split: test_size=.20 seed=2026; "
        "validation_size=.20 of train_val seed=2027"
    )

    manifest = record_or_verify_manifest(
        MANIFEST,
        task="intent_v2",
        dataset_records=rows,
        train_records=[
            {"text": x, "intent": y}
            for x, y in zip(train_x, train_y)
        ],
        validation_records=[
            {"text": x, "intent": y}
            for x, y in zip(val_x, val_y)
        ],
        test_records=[
            {"text": x, "intent": y}
            for x, y in zip(test_x, test_y)
        ],
        split_method=split_method,
        seed=2026,
        group_key=None,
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
                random_state=2026,
            ),
        ),
    ])

    model.fit(train_x, train_y)

    validation_predictions = model.predict(val_x)
    test_predictions = model.predict(test_x)

    class_order = sorted(REQUIRED_INTENTS)

    report = classification_report(
        test_y,
        test_predictions,
        labels=class_order,
        output_dict=True,
        zero_division=0,
    )

    result = {
        "dataset": "independently authored CyberPulse intent V2 dataset",
        "version": "V2",
        "examples": len(rows),
        "class_distribution": counts,
        "classes": class_order,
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
            test_y, test_predictions, labels=class_order
        ).tolist(),
        "class_order": class_order,
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
        "test_manifest": str(MANIFEST.relative_to(ROOT)),
        "limitations": [
            "Project-authored development dataset, not an independent production benchmark.",
            "Confidence values are not calibrated probabilities.",
            "Test results must not be used for model tuning.",
        ],
    }

    MODEL.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL)

    CONFIG.write_text(
        json.dumps(
            {
                "min_confidence": 0.18,
                "classes": class_order,
                "version": "V2",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    REPORT.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8",
    )

    print("INTENT_V2")
    print(json.dumps({
        "examples": len(rows),
        "class_distribution": counts,
        "split": result["split"],
        "accuracy": result["accuracy"],
        "macro_f1": result["macro_f1"],
        "validation_accuracy": result["validation_accuracy"],
        "test_split_sha256": manifest["test_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
