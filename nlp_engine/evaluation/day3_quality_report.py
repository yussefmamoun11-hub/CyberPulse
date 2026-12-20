from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
EVAL = ROOT / "nlp_engine" / "evaluation"


def read_json(name: str) -> dict[str, Any]:
    path = EVAL / name
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def build_report() -> dict[str, Any]:
    intent = read_json("intent_day2_evaluation.json")
    ner = read_json("ner_deployed_pipeline_day2.json")
    relation = read_json("relation_day2_evaluation.json")
    intent_classes = intent.get("per_class", {})
    intent_weak = sorted(
        [{"label": k, "f1": v.get("f1-score"), "support": v.get("support")}
         for k, v in intent_classes.items() if isinstance(v, dict) and isinstance(v.get("f1-score"), (int, float))],
        key=lambda x: x["f1"],
    )[:5]
    ner_classes = ner.get("deployed_hybrid_pipeline", {}).get("per_entity_type", {})
    ner_weak = sorted(
        [{"label": k, "f1": v.get("f1"), "support": v.get("tp", 0) + v.get("fn", 0)}
         for k, v in ner_classes.items() if isinstance(v, dict) and isinstance(v.get("f1"), (int, float))],
        key=lambda x: x["f1"],
    )[:5]
    relation_classes = relation.get("per_class", {})
    relation_weak = sorted(
        [{"label": k, "f1": v.get("f1-score"), "support": v.get("support")}
         for k, v in relation_classes.items() if isinstance(v, dict) and isinstance(v.get("f1-score"), (int, float))],
        key=lambda x: x["f1"],
    )[:5]
    return {
        "report_type": "existing_evaluation_rollup_and_error_triage",
        "generated_from_existing_reports": True,
        "intent": {"examples": intent.get("examples"), "accuracy": intent.get("accuracy"),
                   "macro_f1": intent.get("macro_f1"), "validation_accuracy": intent.get("validation_accuracy"),
                   "weakest_classes": intent_weak},
        "ner": {"test_examples": ner.get("test_examples"),
                "deployed_hybrid_micro_f1": ner.get("deployed_hybrid_pipeline", {}).get("micro", {}).get("f1"),
                "statistical_model_micro_f1": ner.get("statistical_model_only", {}).get("micro", {}).get("f1"),
                "weakest_entity_types": ner_weak},
        "relations": {"examples": relation.get("examples"), "macro_f1": relation.get("macro_f1"),
                      "weakest_classes": relation_weak},
        "limitations": [
            "This file summarizes existing evaluation reports; it does not rerun model evaluation or create new scores.",
            "Intent and relation results use small project-authored/template-based holdouts.",
            "The deployed NER hybrid score shares authored template families across train/test and is not an open-world benchmark.",
            "The statistical NER model-only score is reported separately and is substantially lower than the template-aware hybrid score.",
            "External, independently annotated and template-family-disjoint evaluation is still required for production-quality claims."
        ],
    }


def main() -> None:
    output = EVAL / "day3_quality_summary.json"
    output.write_text(json.dumps(build_report(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"WROTE {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
