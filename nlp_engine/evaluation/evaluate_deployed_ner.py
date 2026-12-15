"""Evaluate the production NER wrapper on the already-defined held-out split.

Does not train or modify model artifacts. Reports statistical-only and deployed
hybrid metrics separately, and detects overlap between literal aliases and the
held-out entity values so lexicon-assisted scores are not silently misreported.
"""
from __future__ import annotations

import json
import random
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from nlp_engine.ner.train_day2 import BANK, build_examples
from nlp_engine.ner.trained_model import SUPPORTED_LABELS, TrainedCyberNER

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "nlp_engine" / "evaluation" / "ner_deployed_pipeline_day2.json"
MANIFEST = ROOT / "nlp_engine" / "evaluation" / "ner_day2_test_manifest.json"


def _score(examples, predictor):
    counts = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for text, spans, _group in examples:
        gold = {(start, end, label) for start, end, label in spans}
        predicted = {
            (item.start_char, item.end_char, item.entity_type)
            for item in predictor(text)
            if item.entity_type in SUPPORTED_LABELS
        }
        for start, end, label in gold & predicted:
            counts[label]["tp"] += 1
        for start, end, label in predicted - gold:
            counts[label]["fp"] += 1
        for start, end, label in gold - predicted:
            counts[label]["fn"] += 1
    total = {key: sum(value[key] for value in counts.values()) for key in ("tp", "fp", "fn")}

    def metrics(values):
        tp, fp, fn = (values[key] for key in ("tp", "fp", "fn"))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {"precision": precision, "recall": recall, "f1": f1, **values}

    per_type = {label: metrics(counts[label]) for label in sorted(SUPPORTED_LABELS)}
    return {
        "micro": metrics(total),
        "per_entity_type": per_type,
        "software_f1": per_type.get("SOFTWARE", {}).get("f1", 0.0),
    }


def _held_out_examples():
    examples = build_examples()
    test_groups = set()
    for index, (label, values) in enumerate(BANK.items()):
        shuffled = list(values)
        random.Random(20261215 + index).shuffle(shuffled)
        test_groups.update(f"{label}:{value}" for value in shuffled[:2])
    return [item for item in examples if item[2] in test_groups]


def main():
    if not MANIFEST.is_file():
        raise SystemExit("Frozen NER test manifest missing; run python -m nlp_engine.evaluation.freeze_day2_splits first.")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    held_out = _held_out_examples()
    if len(held_out) != manifest["counts"]["test"]:
        raise SystemExit("Held-out NER sample count differs from frozen manifest; refusing evaluation.")

    model = TrainedCyberNER.load()
    statistical = _score(
        held_out,
        lambda text: [
            type("Span", (), {"start_char": ent.start_char, "end_char": ent.end_char, "entity_type": ent.label_})()
            for ent in model.nlp(text).ents
        ],
    )
    deployed = _score(held_out, lambda text: model.predict(text).entities)

    model_source = Path(__file__).resolve().parents[1] / "ner" / "trained_model.py"
    source_text = model_source.read_text(encoding="utf-8").casefold()
    heldout_software_values = sorted(
        {text[start:end] for text, spans, _ in held_out for start, end, label in spans if label == "SOFTWARE"}
    )
    literal_alias_overlap = [value for value in heldout_software_values if value.casefold() in source_text]
    alias_contamination = bool(literal_alias_overlap)

    result = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "test_manifest_sha256": manifest["test_sha256"],
        "test_examples": len(held_out),
        "statistical_model_only": statistical,
        "deployed_hybrid_pipeline": deployed,
        "software_test_values": heldout_software_values,
        "literal_alias_overlap_with_heldout_values": literal_alias_overlap,
        "hybrid_gate_eligible": not alias_contamination,
        "limitations": [
            "The test set is a project-authored entity-value holdout, not an external benchmark.",
            "The deployed wrapper includes literal regex aliases; any overlap with held-out values is reported and disqualifies the hybrid score from proving unseen-software generalization.",
            "This evaluator does not train, modify, or replace any model artifact.",
        ],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "test_examples": len(held_out),
        "statistical_micro_f1": statistical["micro"]["f1"],
        "statistical_software_f1": statistical["software_f1"],
        "deployed_micro_f1": deployed["micro"]["f1"],
        "deployed_software_f1": deployed["software_f1"],
        "literal_alias_overlap": literal_alias_overlap,
        "hybrid_gate_eligible": not alias_contamination,
        "report": str(OUTPUT),
    }, indent=2))


if __name__ == "__main__":
    main()
