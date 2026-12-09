"""Preprocessing utilities for the CyberNER token-level STIX dataset."""

import csv
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

REQUIRED_COLUMNS = {
    "Word",
    "Tag",
    "Sentence_ID",
    "STIX_Tag",
    "Source",
}


def is_valid_bio_tag(tag: str) -> bool:
    """Return whether a tag follows the BIO format used by this dataset."""
    if tag == "O":
        return True

    if "-" not in tag:
        return False

    prefix, label = tag.split("-", 1)
    return prefix in {"B", "I"} and bool(label)


def repair_bio_sequence(tags: Iterable[str]) -> tuple[list[str], int]:
    """
    Repair orphan I-tags by converting them to B-tags.

    This is a structural BIO repair, not semantic annotation verification.
    """
    repaired = []
    previous = None
    repair_count = 0

    for original_tag in tags:
        tag = original_tag.strip()

        if not is_valid_bio_tag(tag):
            raise ValueError(f"Invalid BIO tag format: {tag!r}")

        if tag.startswith("I-"):
            label = tag[2:]

            if previous not in (f"B-{label}", f"I-{label}"):
                tag = f"B-{label}"
                repair_count += 1

        repaired.append(tag)
        previous = tag

    return repaired, repair_count


def process_cyberner_csv(
    input_path: str | Path,
    output_path: str | Path,
    report_path: str | Path | None = None,
) -> dict[str, int]:
    """
    Create a repaired CSV without modifying the original dataset.

    BIO continuity is checked within each (Source, Sentence_ID) group.
    These identifiers are treated as groups, not guaranteed sentence bounds.
    """
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(input_path)

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different.")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    stats = Counter()
    previous_by_group: dict[tuple[str, str], str | None] = {}

    with (
        input_path.open("r", encoding="utf-8-sig", newline="") as source,
        output_path.open("w", encoding="utf-8", newline="") as destination,
    ):
        reader = csv.DictReader(source)

        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(
            reader.fieldnames
        ):
            raise ValueError("Dataset does not contain the required columns.")

        writer = csv.DictWriter(
            destination,
            fieldnames=reader.fieldnames,
        )
        writer.writeheader()

        for row in reader:
            stats["tokens"] += 1

            source_name = row["Source"].strip()
            sentence_id = row["Sentence_ID"].strip()
            group_key = (source_name, sentence_id)

            tag = row["STIX_Tag"].strip()

            if not is_valid_bio_tag(tag):
                raise ValueError(
                    f"Invalid tag at token {stats['tokens']}: {tag!r}"
                )

            previous = previous_by_group.get(group_key)

            if tag.startswith("I-"):
                label = tag[2:]

                if previous not in (f"B-{label}", f"I-{label}"):
                    tag = f"B-{label}"
                    stats["repaired_tags"] += 1
                    stats[f"repaired_source_{source_name}"] += 1

            row["STIX_Tag"] = tag
            previous_by_group[group_key] = tag
            writer.writerow(row)

    stats["groups"] = len(previous_by_group)

    if report_path is not None:
        report_path = Path(report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)

        lines = [
            "CyberNER Preprocessing Report",
            "=============================",
            f"Input: {input_path}",
            f"Output: {output_path}",
            f"Total tokens: {stats['tokens']}",
            f"Composite groups: {stats['groups']}",
            f"Repaired BIO tags: {stats['repaired_tags']}",
            "",
            "Repairs by source:",
        ]

        for key, value in sorted(stats.items()):
            if key.startswith("repaired_source_"):
                lines.append(f"{key.removeprefix('repaired_source_')}: {value}")

        lines.extend([
            "",
            "Note: Source and Sentence_ID are treated as group identifiers.",
            "BIO repair does not verify semantic annotation correctness.",
            "The original input file is never modified.",
        ])

        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return dict(stats)
