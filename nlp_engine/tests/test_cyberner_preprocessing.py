import csv

import pytest

from nlp_engine.preprocessing.cyberner import (
    is_valid_bio_tag,
    process_cyberner_csv,
    repair_bio_sequence,
)


def test_valid_bio_tag_formats():
    assert is_valid_bio_tag("O")
    assert is_valid_bio_tag("B-Malware")
    assert is_valid_bio_tag("I-Malware")
    assert not is_valid_bio_tag("X-Malware")
    assert not is_valid_bio_tag("B-")
    assert not is_valid_bio_tag("Malware")


def test_repair_orphan_i_tag():
    tags = ["O", "I-Malware", "I-Malware", "O"]
    repaired, count = repair_bio_sequence(tags)

    assert repaired == ["O", "B-Malware", "I-Malware", "O"]
    assert count == 1


def test_repair_different_entity_type():
    tags = ["B-Malware", "I-Tool"]
    repaired, count = repair_bio_sequence(tags)

    assert repaired == ["B-Malware", "B-Tool"]
    assert count == 1


def test_valid_sequence_is_unchanged():
    tags = ["B-Tool", "I-Tool", "O", "B-Malware", "I-Malware"]
    repaired, count = repair_bio_sequence(tags)

    assert repaired == tags
    assert count == 0


def test_invalid_tag_raises_error():
    with pytest.raises(ValueError):
        repair_bio_sequence(["B-Malware", "X-Tool"])


def test_csv_processing_preserves_original(tmp_path):
    source = tmp_path / "input.csv"
    output = tmp_path / "processed" / "output.csv"
    report = tmp_path / "processed" / "report.txt"

    fields = ["Word", "Tag", "Sentence_ID", "STIX_Tag", "Source"]

    rows = [
        {
            "Word": "unknown",
            "Tag": "O",
            "Sentence_ID": "1",
            "STIX_Tag": "I-Malware",
            "Source": "CyNER",
        },
        {
            "Word": "family",
            "Tag": "I-MAL",
            "Sentence_ID": "1",
            "STIX_Tag": "I-Malware",
            "Source": "CyNER",
        },
    ]

    with source.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    original_content = source.read_text(encoding="utf-8")

    stats = process_cyberner_csv(source, output, report)

    with output.open("r", encoding="utf-8", newline="") as file:
        processed_rows = list(csv.DictReader(file))

    assert stats["tokens"] == 2
    assert stats["repaired_tags"] == 1
    assert processed_rows[0]["STIX_Tag"] == "B-Malware"
    assert processed_rows[1]["STIX_Tag"] == "I-Malware"
    assert source.read_text(encoding="utf-8") == original_content
    assert report.exists()


def test_input_and_output_must_be_different(tmp_path):
    source = tmp_path / "same.csv"
    source.write_text("test", encoding="utf-8")

    with pytest.raises(ValueError):
        process_cyberner_csv(source, source)
