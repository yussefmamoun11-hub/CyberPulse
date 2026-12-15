from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "nlp_engine/datasets/raw/cyberner_combined_stix.csv"
CLEAN = ROOT / "nlp_engine/datasets/processed/cyberner_combined_stix_clean.csv"
OUT = ROOT / "nlp_engine/datasets/processed"
REPORT = OUT / "ner_split_report.json"

BOUNDARIES = {".", "!", "?", "。", "！", "？"}
RANDOM_STATE = 42
TEST_SIZE = 0.15
VALIDATION_SIZE = 0.15


def repair_bio(tags: list[str]) -> tuple[list[str], int]:
    repaired = []
    previous_entity = None
    changes = 0

    for tag in tags:
        if tag == "O" or not tag:
            repaired.append(tag or "O")
            previous_entity = None
            continue

        prefix, separator, entity = tag.partition("-")

        if not separator or prefix not in {"B", "I"} or not entity:
            repaired.append("O")
            previous_entity = None
            continue

        if prefix == "I" and previous_entity != entity:
            tag = f"B-{entity}"
            changes += 1

        repaired.append(tag)
        previous_entity = entity

    return repaired, changes


def split_group(words: list[str], tags: list[str]) -> list[tuple[list[str], list[str]]]:
    sentences = []
    current_words = []
    current_tags = []

    for word, tag in zip(words, tags):
        current_words.append(word)
        current_tags.append(tag)

        # A sentence boundary is accepted only at a standalone
        # punctuation token outside an entity.
        if word.strip() in BOUNDARIES and tag == "O":
            if current_words:
                sentences.append((current_words, current_tags))
            current_words = []
            current_tags = []

    if current_words:
        sentences.append((current_words, current_tags))

    return sentences


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    source_path = CLEAN if CLEAN.exists() else RAW
    if not source_path.exists():
        raise FileNotFoundError(f"Dataset not found. Expected {RAW} or {CLEAN}")

    df = pd.read_csv(source_path)

    required = {"Word", "Source", "Sentence_ID", "STIX_Tag"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")

    df["Word"] = df["Word"].fillna("").astype(str)
    df["STIX_Tag"] = df["STIX_Tag"].fillna("O").astype(str)

    records = []
    total_repairs = 0
    total_groups = 0

    for (source, sentence_id), group in df.groupby(
        ["Source", "Sentence_ID"], sort=False
    ):
        total_groups += 1
        words = group["Word"].tolist()
        tags, repaired = repair_bio(group["STIX_Tag"].tolist())
        total_repairs += repaired

        for sentence_index, (sentence_words, sentence_tags) in enumerate(
            split_group(words, tags)
        ):
            for token_index, (word, tag) in enumerate(
                zip(sentence_words, sentence_tags)
            ):
                records.append(
                    {
                        "Source": source,
                        "Sentence_ID": sentence_id,
                        "Group_ID": f"{source}::{sentence_id}",
                        "Sentence_Index": sentence_index,
                        "Token_Index": token_index,
                        "Word": word,
                        "STIX_Tag": tag,
                    }
                )

    prepared = pd.DataFrame(records)

    if prepared.empty:
        raise ValueError("No NER records were generated.")

    group_table = prepared[["Group_ID"]].drop_duplicates()
    groups = group_table["Group_ID"].to_numpy()

    first_split = GroupShuffleSplit(
        n_splits=1, test_size=TEST_SIZE, random_state=RANDOM_STATE
    )
    train_val_idx, test_idx = next(first_split.split(group_table, groups=groups))

    train_val_groups = groups[train_val_idx]
    second_split = GroupShuffleSplit(
        n_splits=1,
        test_size=VALIDATION_SIZE / (1 - TEST_SIZE),
        random_state=RANDOM_STATE,
    )
    train_idx, val_idx = next(
        second_split.split(
            group_table.iloc[train_val_idx],
            groups=train_val_groups,
        )
    )

    train_groups = set(train_val_groups[train_idx])
    val_groups = set(train_val_groups[val_idx])
    test_groups = set(groups[test_idx])

    if (
        train_groups & val_groups
        or train_groups & test_groups
        or val_groups & test_groups
    ):
        raise RuntimeError("Group leakage detected between dataset splits.")

    prepared["Split"] = prepared["Group_ID"].map(
        lambda group_id: (
            "train"
            if group_id in train_groups
            else "validation"
            if group_id in val_groups
            else "test"
        )
    )

    split_dir = OUT / "splits"
    split_dir.mkdir(exist_ok=True)

    for split_name in ("train", "validation", "test"):
        subset = prepared[prepared["Split"] == split_name]
        subset.to_csv(
            split_dir / f"{split_name}.csv",
            index=False,
        )

    entity_tags = sorted(
        {tag[2:] for tag in prepared["STIX_Tag"] if tag.startswith(("B-", "I-"))}
    )

    report = {
        "dataset": "CyberNER",
        "source_file": source_path.name,
        "label_column": "STIX_Tag",
        "grouping": ["Source", "Sentence_ID"],
        "split_method": "GroupShuffleSplit",
        "random_state": RANDOM_STATE,
        "split_ratios_requested": {
            "train": 0.70,
            "validation": 0.15,
            "test": 0.15,
        },
        "total_tokens": len(prepared),
        "total_groups": total_groups,
        "total_segments": int(
            prepared[["Group_ID", "Sentence_Index"]].drop_duplicates().shape[0]
        ),
        "bio_repairs": total_repairs,
        "entity_types": entity_tags,
        "splits": {},
        "limitations": [
            "Sentence boundaries are reconstructed only at standalone punctuation tokens outside entities.",
            "Composite source and sentence IDs are treated as grouping units, not verified document identities.",
            "Dataset redistribution remains blocked pending upstream license verification.",
            "This preprocessing does not claim semantic annotation correctness.",
        ],
    }

    for name in ("train", "validation", "test"):
        subset = prepared[prepared["Split"] == name]
        report["splits"][name] = {
            "tokens": len(subset),
            "groups": int(subset["Group_ID"].nunique()),
            "segments": int(
                subset[["Group_ID", "Sentence_Index"]].drop_duplicates().shape[0]
            ),
        }

    REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report, indent=2))
    print("\nNER preprocessing and group-aware split completed.")


if __name__ == "__main__":
    main()
