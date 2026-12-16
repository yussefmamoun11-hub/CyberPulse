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
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

ROOT = Path(__file__).resolve().parents[2]

DATASET = ROOT / "nlp_engine/datasets/domain_v3.csv"
MODEL = ROOT / "nlp_engine/models/domain_v3.joblib"
CONFIG = ROOT / "nlp_engine/models/domain_v3_config.json"
REPORT = ROOT / "nlp_engine/evaluation/domain_v3_evaluation.json"
MANIFEST = ROOT / "nlp_engine/evaluation/domain_v3_test_manifest.json"

CYBER = "CYBERSECURITY"
OOD = "OUT_OF_DOMAIN"
CLASS_ORDER = [CYBER, OOD]
SEED = 2035


def load_dataset():
    with DATASET.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    required = {"text", "label", "scenario_id"}
    if not rows or not required.issubset(rows[0]):
        raise ValueError("Invalid Domain V3 dataset schema")

    counts = Counter(row["label"] for row in rows)
    if counts != {CYBER: 72, OOD: 72}:
        raise ValueError(f"Unexpected class distribution: {counts}")

    normalized = [
        " ".join(row["text"].casefold().split())
        for row in rows
    ]
    if len(normalized) != len(set(normalized)):
        raise ValueError("Duplicate text detected")

    scenario_labels = {}
    for row in rows:
        scenario = row["scenario_id"]
        label = row["label"]

        if scenario in scenario_labels and scenario_labels[scenario] != label:
            raise ValueError(
                f"Scenario {scenario} contains multiple labels"
            )

        scenario_labels[scenario] = label

    if len(scenario_labels) != 24:
        raise ValueError(
            f"Expected 24 scenarios, got {len(scenario_labels)}"
        )

    return rows


def split_dataset(rows):
    texts = [r["text"] for r in rows]
    labels = [r["label"] for r in rows]
    groups = [r["scenario_id"] for r in rows]

    outer = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=SEED,
    )

    train_val_idx, test_idx = next(
        outer.split(texts, labels, groups)
    )

    train_val_x = [texts[i] for i in train_val_idx]
    train_val_y = [labels[i] for i in train_val_idx]
    train_val_groups = [groups[i] for i in train_val_idx]

    inner = StratifiedGroupKFold(
        n_splits=4,
        shuffle=True,
        random_state=SEED + 1,
    )

    train_idx, val_idx = next(
        inner.split(
            train_val_x,
            train_val_y,
            train_val_groups,
        )
    )

    def select(source, indices):
        return [source[i] for i in indices]

    train_x = select(train_val_x, train_idx)
    train_y = select(train_val_y, train_idx)
    train_groups = select(train_val_groups, train_idx)

    val_x = select(train_val_x, val_idx)
    val_y = select(train_val_y, val_idx)
    val_groups = select(train_val_groups, val_idx)

    test_x = select(texts, test_idx)
    test_y = select(labels, test_idx)
    test_groups = select(groups, test_idx)

    group_sets = [
        set(train_groups),
        set(val_groups),
        set(test_groups),
    ]

    if group_sets[0] & group_sets[1]:
        raise RuntimeError("Train/validation scenario leakage")

    if group_sets[0] & group_sets[2]:
        raise RuntimeError("Train/test scenario leakage")

    if group_sets[1] & group_sets[2]:
        raise RuntimeError("Validation/test scenario leakage")

    for name, split_labels in (
        ("train", train_y),
        ("validation", val_y),
        ("test", test_y),
    ):
        counts = Counter(split_labels)
        if set(counts) != {CYBER, OOD}:
            raise ValueError(
                f"{name} does not contain both classes: {counts}"
            )

    def records(xs, ys, gs):
        return [
            {"text": x, "label": y, "scenario_id": g}
            for x, y, g in zip(xs, ys, gs)
        ]

    split_data = {
        "train": records(train_x, train_y, train_groups),
        "validation": records(val_x, val_y, val_groups),
        "test": records(test_x, test_y, test_groups),
    }

    metadata = {
        name: {
            "examples": len(data),
            "scenarios": len({r["scenario_id"] for r in data}),
            "class_distribution": dict(
                Counter(r["label"] for r in data)
            ),
        }
        for name, data in split_data.items()
    }

    return (
        train_x, train_y,
        val_x, val_y,
        test_x, test_y,
        split_data, metadata,
    )


def main():
    rows = load_dataset()

    (
        train_x, train_y,
        val_x, val_y,
        test_x, test_y,
        split_data, split_metadata,
    ) = split_dataset(rows)

    split_method = (
        "Nested StratifiedGroupKFold: outer n_splits=5 seed=2035; "
        "inner n_splits=4 seed=2036; groups kept intact"
    )

    manifest = record_or_verify_manifest(
        MANIFEST,
        task="domain_v3",
        dataset_records=rows,
        train_records=split_data["train"],
        validation_records=split_data["validation"],
        test_records=split_data["test"],
        split_method=split_method,
        seed=SEED,
        group_key="scenario_id",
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

    val_predictions = model.predict(val_x)
    test_predictions = model.predict(test_x)

    report = classification_report(
        test_y,
        test_predictions,
        labels=CLASS_ORDER,
        output_dict=True,
        zero_division=0,
    )

    result = {
        "version": "DOMAIN_V3",
        "dataset": "CyberPulse cybersecurity vs out-of-domain",
        "examples": len(rows),
        "class_distribution": dict(
            Counter(r["label"] for r in rows)
        ),
        "split": split_metadata,
        "accuracy": accuracy_score(test_y, test_predictions),
        "precision_macro": precision_score(
            test_y, test_predictions,
            average="macro", zero_division=0,
        ),
        "recall_macro": recall_score(
            test_y, test_predictions,
            average="macro", zero_division=0,
        ),
        "macro_f1": f1_score(
            test_y, test_predictions,
            average="macro", zero_division=0,
        ),
        "validation_accuracy": accuracy_score(
            val_y, val_predictions
        ),
        "per_class": report,
        "confusion_matrix": confusion_matrix(
            test_y, test_predictions,
            labels=CLASS_ORDER,
        ).tolist(),
        "class_order": CLASS_ORDER,
        "group_key": "scenario_id",
        "group_overlap": False,
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
        "limitations": [
            "Small project-authored dataset; not a production benchmark.",
            "Scenario-level split reduces related-example leakage.",
            "Class probabilities are not calibrated.",
            "The frozen test set must not be used for tuning.",
            "Independent challenge evaluation is still required.",
        ],
    }

    MODEL.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model, MODEL)

    CONFIG.write_text(
        json.dumps({
            "version": "DOMAIN_V3",
            "positive_label": CYBER,
            "negative_label": OOD,
            "decision_threshold": 0.5,
            "classes": CLASS_ORDER,
            "group_key": "scenario_id",
        }, indent=2) + "\n",
        encoding="utf-8",
    )

    REPORT.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    print("DOMAIN V3 TRAINING COMPLETE")
    print(json.dumps({
        "examples": len(rows),
        "split": split_metadata,
        "accuracy": result["accuracy"],
        "precision_macro": result["precision_macro"],
        "recall_macro": result["recall_macro"],
        "macro_f1": result["macro_f1"],
        "validation_accuracy": result["validation_accuracy"],
        "group_key": "scenario_id",
        "group_overlap": False,
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
