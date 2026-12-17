from __future__ import annotations

import json
import re
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = ROOT / "nlp_engine/models/domain_v4.joblib"
CONFIG_PATH = ROOT / "nlp_engine/models/domain_v4_config.json"
REQUIRED_CLASSES = {"CYBERSECURITY", "OUT_OF_DOMAIN"}


class DomainClassifier:
    """Binary cybersecurity-domain gate used before intent classification."""

    def __init__(self, pipeline, *, decision_threshold: float = 0.5):
        self.pipeline = pipeline
        self.decision_threshold = decision_threshold
        classes = {str(value) for value in pipeline.classes_}
        if classes != REQUIRED_CLASSES:
            raise ValueError(f"Unexpected domain classes: {sorted(classes)}")
        if not 0.0 < decision_threshold < 1.0:
            raise ValueError("Invalid domain decision threshold")
        self.positive_index = next(
            i for i, value in enumerate(pipeline.classes_)
            if str(value) == "CYBERSECURITY"
        )

    @classmethod
    def load(cls, model_path: str | Path = MODEL_PATH):
        path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(
                f"Domain model missing: {path}; train DOMAIN_V4 first"
            )
        threshold = 0.5
        if CONFIG_PATH.is_file():
            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            threshold = float(config.get("decision_threshold", threshold))
        return cls(joblib.load(path), decision_threshold=threshold)

    def predict(self, text: str) -> dict:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Domain input cannot be empty")
        probabilities = self.pipeline.predict_proba([text])[0]
        confidence = float(probabilities[self.positive_index])

        # A canonical CVE identifier is an explicit vulnerability reference.
        # Keep the model probability unchanged and expose the rule separately.
        has_cve_identifier = re.search(
            r"(?<![A-Z0-9-])CVE-\d{4}-\d{4,}(?![A-Z0-9-])",
            text,
            flags=re.IGNORECASE,
        ) is not None
        matched_rule = "CVE_IDENTIFIER" if has_cve_identifier else None

        accepted = (
            confidence >= self.decision_threshold
            or has_cve_identifier
        )
        return {
            "label": "CYBERSECURITY" if accepted else "OUT_OF_DOMAIN",
            "confidence": confidence,
            "is_cybersecurity": accepted,
            "matched_rule": matched_rule,
            "decision_source": "rule" if matched_rule else "model",
        }
