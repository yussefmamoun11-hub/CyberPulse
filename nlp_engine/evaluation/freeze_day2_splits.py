"""Freeze the exact existing Day 2 test splits without retraining models."""
from __future__ import annotations

import csv
import json
import random
from pathlib import Path

from sklearn.model_selection import GroupShuffleSplit, train_test_split

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "nlp_engine" / "evaluation"


def freeze_intent() -> dict:
    from nlp_engine.intent.train_day2 import DATASET, REPORT

    with DATASET.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    texts = [row["text"] for row in rows]
    labels = [row["intent"] for row in rows]
    indexes = list(range(len(rows)))
    train_val_idx, test_idx, train_val_labels, _ = train_test_split(
        indexes, labels, test_size=0.20, random_state=42, stratify=labels
    )
    train_idx, val_idx, _, _ = train_test_split(
        train_val_idx,
        train_val_labels,
        test_size=0.1875,
        random_state=43,
        stratify=train_val_labels,
    )
    manifest = record_or_verify_manifest(
        EVAL / "intent_day2_test_manifest.json",
        task="intent",
        dataset_records=rows,
        train_records=[rows[i] for i in train_idx],
        validation_records=[rows[i] for i in val_idx],
        test_records=[rows[i] for i in test_idx],
        split_method="stratified train_test_split: test_size=.20 seed=42; validation_size=.1875 seed=43",
        seed=42,
        group_key=None,
    )
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    report.update(
        {
            "test_set_frozen": True,
            "test_split_sha256": manifest["test_sha256"],
            "test_manifest": "nlp_engine/evaluation/intent_day2_test_manifest.json",
            "test_split_frozen_at_utc": manifest["frozen_at_utc"],
            "micro_f1": report["accuracy"],
            "evaluation_scope": "held-out project-authored development set; not an external production benchmark",
        }
    )
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return manifest


def freeze_ner() -> dict:
    from nlp_engine.ner.train_day2 import BANK, REPORT, build_examples

    examples = build_examples()
    train_groups: set[str] = set()
    validation_groups: set[str] = set()
    test_groups: set[str] = set()
    for index, (label, values) in enumerate(BANK.items()):
        shuffled = list(values)
        random.Random(20261215 + index).shuffle(shuffled)
        test_groups.update(f"{label}:{value}" for value in shuffled[:2])
        validation_groups.add(f"{label}:{shuffled[2]}")
        train_groups.update(f"{label}:{value}" for value in shuffled[3:])
    train = [item for item in examples if item[2] in train_groups]
    validation = [item for item in examples if item[2] in validation_groups]
    test = [item for item in examples if item[2] in test_groups]
    serial = lambda items: [
        {"text": text, "entities": spans, "group": group}
        for text, spans, group in items
    ]
    manifest = record_or_verify_manifest(
        EVAL / "ner_day2_test_manifest.json",
        task="ner",
        dataset_records=serial(examples),
        train_records=serial(train),
        validation_records=serial(validation),
        test_records=serial(test),
        split_method="entity-value-group holdout: 2 values per entity type for test; 1 for validation",
        seed=20261215,
        group_key="entity_type:entity_value",
    )
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    report.update(
        {
            "test_set_frozen": True,
            "test_split_sha256": manifest["test_sha256"],
            "test_manifest": "nlp_engine/evaluation/ner_day2_test_manifest.json",
            "test_split_frozen_at_utc": manifest["frozen_at_utc"],
            "evaluation_scope": "held-out entity-value development set; not an external production benchmark",
        }
    )
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return manifest


def freeze_relations() -> dict:
    from nlp_engine.relation_extraction.train_day2 import REPORT, build_data

    rows = build_data()
    features = [row["features"] for row in rows]
    labels = [row["label"] for row in rows]
    groups = [row["group"] for row in rows]
    train_idx, test_idx = next(
        GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42).split(
            features, labels, groups
        )
    )
    serial = lambda item: {
        key: item[key]
        for key in ("text", "subject", "subject_type", "object", "object_type", "label", "group")
    }
    train = [rows[i] for i in train_idx]
    test = [rows[i] for i in test_idx]
    manifest = record_or_verify_manifest(
        EVAL / "relation_day2_test_manifest.json",
        task="relation_extraction",
        dataset_records=[serial(row) for row in rows],
        train_records=[serial(row) for row in train],
        validation_records=[],
        test_records=[serial(row) for row in test],
        split_method="GroupShuffleSplit test_size=.25 seed=42; groups currently use unique text rows",
        seed=42,
        group_key="label:subject:object:text",
    )
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    report.update(
        {
            "test_set_frozen": True,
            "test_split_sha256": manifest["test_sha256"],
            "test_manifest": "nlp_engine/evaluation/relation_day2_test_manifest.json",
            "test_split_frozen_at_utc": manifest["frozen_at_utc"],
            "evaluation_scope": "small project-authored synthetic template holdout; preliminary only",
            "template_family_holdout": False,
            "quality_warning": "The 16-example split is too small to support a production-quality claim; template families overlap between train and test.",
        }
    )
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    results = {
        "intent": freeze_intent(),
        "ner": freeze_ner(),
        "relations": freeze_relations(),
    }
    print(json.dumps({k: {"test_sha256": v["test_sha256"], "counts": v["counts"]} for k, v in results.items()}, indent=2))
    print("Existing models were not trained or modified.")


if __name__ == "__main__":
    main()
