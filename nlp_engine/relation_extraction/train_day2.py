from __future__ import annotations

import json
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
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

from nlp_engine.relation_extraction.trained_model import (
    MODEL_PATH,
    NO_RELATION,
    REQUIRED_RELATIONS,
    pair_features,
)

ROOT = Path(__file__).resolve().parents[2]
ANNOTATIONS = (
    ROOT / "nlp_engine" / "datasets" / "relation_day2_project_annotations.jsonl"
)
REPORT = ROOT / "nlp_engine" / "evaluation" / "relation_day2_evaluation.json"

RELATION_TEMPLATES = {
    "PRODUCT_AFFECTED_BY_VULNERABILITY": [
        ("{s} is affected by {o}.", "SOFTWARE", "CVE"),
        ("The advisory confirms that {s} is vulnerable to {o}.", "SOFTWARE", "CVE"),
        ("{o} impacts the product {s}.", "SOFTWARE", "CVE"),
        ("Investigation links {s} to exploitation of {o}.", "SOFTWARE", "CVE"),
    ],
    "VENDOR_PUBLISHES_PRODUCT": [
        ("{s} publishes the product {o}.", "VENDOR", "PRODUCT"),
        ("The vendor {s} released {o}.", "VENDOR", "PRODUCT"),
        ("{o} is a product published by {s}.", "VENDOR", "PRODUCT"),
        ("The product {o} is maintained and published by {s}.", "VENDOR", "PRODUCT"),
    ],
    "VULNERABILITY_AFFECTS_VERSION": [
        ("{s} affects version {o}.", "CVE", "VERSION"),
        ("The affected release for {s} includes version {o}.", "CVE", "VERSION"),
        ("Version {o} is impacted by {s}.", "CVE", "VERSION"),
        ("The advisory says {s} impacts release {o}.", "CVE", "VERSION"),
    ],
    "ASSET_CONTAINS_COMPONENT": [
        ("Asset {s} contains component {o}.", "ASSET", "SOFTWARE"),
        ("The inventory shows {o} installed on asset {s}.", "ASSET", "SOFTWARE"),
        ("Component {o} belongs to asset {s}.", "ASSET", "SOFTWARE"),
        ("Asset {s} runs the component {o}.", "ASSET", "SOFTWARE"),
    ],
    "COMPONENT_HAS_VERSION": [
        ("{s} runs version {o}.", "SOFTWARE", "VERSION"),
        ("The installed component {s} has release {o}.", "SOFTWARE", "VERSION"),
        ("Version {o} is installed for {s}.", "SOFTWARE", "VERSION"),
        ("The inventory records {s} at version {o}.", "SOFTWARE", "VERSION"),
    ],
    "ADVISORY_DESCRIBES_VULNERABILITY": [
        ("Advisory {s} describes vulnerability {o}.", "ADVISORY", "CVE"),
        ("The vulnerability {o} is described by advisory {s}.", "ADVISORY", "CVE"),
        ("Advisory {s} documents details for {o}.", "ADVISORY", "CVE"),
        ("The report {s} contains the vulnerability record {o}.", "ADVISORY", "CVE"),
    ],
    "FINDING_RELATES_TO_ASSET": [
        ("Finding {s} relates to asset {o}.", "FINDING", "ASSET"),
        ("Asset {o} is associated with finding {s}.", "FINDING", "ASSET"),
        ("The finding {s} was detected on asset {o}.", "FINDING", "ASSET"),
        ("Finding {s} references the affected asset {o}.", "FINDING", "ASSET"),
    ],
}
VALUES = {
    "SOFTWARE": [
        "OpenSSH",
        "Nginx",
        "PostgreSQL",
        "OpenSSL",
        "Redis",
        "MongoDB",
        "Apache Tomcat",
        "Kubernetes",
    ],
    "CVE": [
        "CVE-2024-12345",
        "CVE-2023-44487",
        "CVE-2021-44228",
        "CVE-2024-3400",
        "CVE-2022-22965",
        "CVE-2023-34362",
        "CVE-2022-1388",
        "CVE-2025-1001",
    ],
    "VENDOR": [
        "Microsoft",
        "Cisco",
        "Red Hat",
        "Oracle",
        "Fortinet",
        "Google",
        "VMware",
        "OpenBSD",
    ],
    "PRODUCT": [
        "Exchange Server",
        "FortiGate 100F",
        "Windows Defender",
        "Cisco ASA",
        "Oracle Database",
        "GitLab CE",
        "Confluence Server",
        "Azure Kubernetes Service",
    ],
    "VERSION": [
        "9.0",
        "2.4.49",
        "16.0.1",
        "1.25.3",
        "8.0.36",
        "7.4.2",
        "2022",
        "24.04",
    ],
    "ASSET": [
        "web-prod-01",
        "db-server-07",
        "workstation-042",
        "app-cluster-a",
        "edge-firewall-02",
        "mail-gateway-03",
        "linux-host-11",
        "api-node-09",
    ],
    "ADVISORY": [
        "GHSA-abcd-1234-efgh",
        "ADV-2025-0042",
        "MSRC-2025-006",
        "NVD-2024-12345",
        "OSV-2025-1001",
        "GHSA-qwer-tyui-opas",
        "ADV-2024-0099",
        "GHSA-88xx-99yy-zzzz",
    ],
    "FINDING": [
        "FND-1001",
        "FND-1002",
        "FND-2025-01",
        "FINDING-2025-02",
        "FND-2024-83",
        "FINDING-007",
        "FND-9001",
        "FND-2026-14",
    ],
}


def make_pair(text, subject_text, subject_type, object_text, object_type, label):
    s = text.index(subject_text)
    o = text.index(object_text)
    subject = type(
        "Entity",
        (),
        {
            "text": subject_text,
            "entity_type": subject_type,
            "start_char": s,
            "end_char": s + len(subject_text),
        },
    )()
    object_ = type(
        "Entity",
        (),
        {
            "text": object_text,
            "entity_type": object_type,
            "start_char": o,
            "end_char": o + len(object_text),
        },
    )()
    return {
        "text": text,
        "subject": subject_text,
        "subject_type": subject_type,
        "object": object_text,
        "object_type": object_type,
        "label": label,
        "group": f"{label}:{subject_text}:{object_text}:{text}",
        "features": pair_features(text, subject, object_),
    }


def build_data():
    rows = []
    for label, templates in RELATION_TEMPLATES.items():
        for index in range(8):
            template, subject_type, object_type = templates[index % len(templates)]
            subject_text = VALUES[subject_type][index]
            object_text = VALUES[object_type][(index + 2) % len(VALUES[object_type])]
            text = template.format(s=subject_text, o=object_text)
            rows.append(
                make_pair(
                    text, subject_text, subject_type, object_text, object_type, label
                )
            )
    negatives = [
        (
            "OpenSSH and CVE-2024-12345 appear in the same inventory export.",
            "OpenSSH",
            "SOFTWARE",
            "CVE-2024-12345",
            "CVE",
        ),
        (
            "Microsoft and Cisco were both discussed in the meeting.",
            "Microsoft",
            "VENDOR",
            "Cisco",
            "VENDOR",
        ),
        (
            "The report lists version 9.0 and version 2.4.49 without connecting them.",
            "9.0",
            "VERSION",
            "2.4.49",
            "VERSION",
        ),
        (
            "The asset web-prod-01 and PostgreSQL are mentioned in separate sections.",
            "web-prod-01",
            "ASSET",
            "PostgreSQL",
            "SOFTWARE",
        ),
        (
            "Finding FND-1001 and advisory GHSA-abcd-1234-efgh are listed in the archive.",
            "FND-1001",
            "FINDING",
            "GHSA-abcd-1234-efgh",
            "ADVISORY",
        ),
    ]
    for index in range(8):
        text, s, st, o, ot = negatives[index % len(negatives)]
        # Vary the sentence prefix to reduce memorization of one negative example.
        text = f"During review {index + 1}: {text}"
        rows.append(make_pair(text, s, st, o, ot, NO_RELATION))
    return rows


def main():
    rows = build_data()
    if {row["label"] for row in rows} != REQUIRED_RELATIONS | {NO_RELATION}:
        raise RuntimeError("Relation training dataset is missing a required class")
    ANNOTATIONS.parent.mkdir(parents=True, exist_ok=True)
    with ANNOTATIONS.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(
                json.dumps(
                    {
                        k: row[k]
                        for k in (
                            "text",
                            "subject",
                            "subject_type",
                            "object",
                            "object_type",
                            "label",
                            "group",
                        )
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    features = [row["features"] for row in rows]
    labels = [row["label"] for row in rows]
    groups = [row["group"] for row in rows]
    train_idx, test_idx = next(
        GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42).split(
            features, labels, groups
        )
    )
    train_x = [features[index] for index in train_idx]
    test_x = [features[index] for index in test_idx]
    train_y = [labels[index] for index in train_idx]
    test_y = [labels[index] for index in test_idx]
    serialize = lambda item: {
        key: item[key]
        for key in ("text", "subject", "subject_type", "object", "object_type", "label", "group")
    }
    record_or_verify_manifest(
        ROOT / "nlp_engine" / "evaluation" / "relation_day2_test_manifest.json",
        task="relation_extraction",
        dataset_records=[serialize(row) for row in rows],
        train_records=[serialize(rows[index]) for index in train_idx],
        validation_records=[],
        test_records=[serialize(rows[index]) for index in test_idx],
        split_method="GroupShuffleSplit test_size=.25 seed=42; groups currently use unique text rows",
        seed=42,
        group_key="label:subject:object:text",
    )
    model = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=1,
                    max_features=20000,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=2500, class_weight="balanced", C=2.0, random_state=42
                ),
            ),
        ]
    )
    model.fit(train_x, train_y)
    predictions = model.predict(test_x)
    labels_sorted = sorted(set(labels))
    result = {
        "dataset": "project-authored cybersecurity relation annotations",
        "examples": len(rows),
        "split": {"train": len(train_x), "test": len(test_x)},
        "labels": labels_sorted,
        "accuracy": accuracy_score(test_y, predictions),
        "precision_macro": precision_score(
            test_y, predictions, average="macro", zero_division=0
        ),
        "recall_macro": recall_score(
            test_y, predictions, average="macro", zero_division=0
        ),
        "macro_f1": f1_score(test_y, predictions, average="macro", zero_division=0),
        "per_class": classification_report(
            test_y, predictions, output_dict=True, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(
            test_y, predictions, labels=labels_sorted
        ).tolist(),
        "class_order": labels_sorted,
        "limitations": [
            "Project-authored dataset is a small development set.",
            "Scores are preliminary and not independent production metrics.",
            "NO_RELATION is an explicit class; low-confidence relations are omitted.",
        ],
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        "RELATION_DAY2",
        json.dumps(
            {k: result[k] for k in ("examples", "split", "accuracy", "macro_f1")},
            indent=2,
        ),
    )


if __name__ == "__main__":
    main()
