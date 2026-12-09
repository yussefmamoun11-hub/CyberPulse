from nlp_engine.preprocessing.build_ner_splits import (
    repair_bio,
    split_group,
)


def test_repairs_orphan_inside_tag():
    tags, count = repair_bio(["I-Malware", "I-Malware", "O"])
    assert tags == ["B-Malware", "I-Malware", "O"]
    assert count == 1


def test_preserves_valid_bio_sequence():
    original = ["B-Malware", "I-Malware", "O", "B-Tool"]
    tags, count = repair_bio(original)
    assert tags == original
    assert count == 0


def test_repairs_entity_type_transition():
    tags, count = repair_bio(["B-Malware", "I-Tool"])
    assert tags == ["B-Malware", "B-Tool"]
    assert count == 1


def test_splits_on_standalone_sentence_punctuation():
    result = split_group(
        ["Malware", "detected", ".", "Tool", "found", "!"],
        ["B-Malware", "O", "O", "B-Tool", "O", "O"],
    )
    assert len(result) == 2
    assert result[0][0] == ["Malware", "detected", "."]
    assert result[1][0] == ["Tool", "found", "!"]


def test_does_not_split_inside_entity():
    result = split_group(
        ["example", ".", "com", "detected", "."],
        ["B-Domain-Name", "I-Domain-Name", "I-Domain-Name", "O", "O"],
    )
    assert len(result) == 1
    assert result[0][0] == [
        "example", ".", "com", "detected", "."
    ]


def test_keeps_final_segment_without_punctuation():
    result = split_group(
        ["Malware", "detected"],
        ["B-Malware", "O"],
    )
    assert len(result) == 1
    assert result[0][0] == ["Malware", "detected"]


def test_empty_input():
    assert split_group([], []) == []
