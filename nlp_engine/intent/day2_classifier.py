from __future__ import annotations

import json
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = ROOT / "nlp_engine" / "models" / "intent_day2.joblib"
CONFIG_PATH = ROOT / "nlp_engine" / "models" / "intent_day2_config.json"
REQUIRED_INTENTS = {
    "VULNERABILITY_LOOKUP",
    "ASSET_INFORMATION",
    "VERSION_ANALYSIS",
    "THREAT_INTELLIGENCE_QUERY",
    "SECURITY_EXPLANATION",
    "RISK_ASSESSMENT",
    "REMEDIATION_REQUEST",
    "VERIFICATION_REQUEST",
    "MONITORING_ALERT_QUERY",
}
SECURITY_TERMS = {
    "security",
    "cyber",
    "cve",
    "vulnerability",
    "vulnerable",
    "exploit",
    "asset",
    "server",
    "software",
    "version",
    "patch",
    "remediation",
    "threat",
    "malware",
    "ransomware",
    "alert",
    "finding",
    "risk",
    "siem",
    "soc",
    "firewall",
    "endpoint",
    "network",
    "incident",
    "advisory",
    "ioc",
    "mitre",
    "attack",
    "ssh",
    "apache",
    "openssl",
    "openssh",
    "database",
    "fix",
    "remediate",
    "upgrade",
    "affected",
    "mitigate",
    "patching",
}


class Day2IntentClassifier:
    """Nine-class intent inference with a conservative out-of-domain guard."""

    def __init__(self, pipeline, *, min_confidence: float = 0.18):
        self.pipeline = pipeline
        self.min_confidence = min_confidence
        classes = {str(x) for x in self.pipeline.classes_}
        if classes != REQUIRED_INTENTS:
            raise ValueError(
                f"Intent model classes do not match Day 2 contract: {sorted(classes)}"
            )

    @classmethod
    def load(cls, model_path: str | Path = MODEL_PATH):
        path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(
                f"Day 2 intent model not found at {path}; run python -m nlp_engine.intent.train_day2"
            )
        config = CONFIG_PATH
        threshold = 0.18
        if config.is_file():
            threshold = float(
                json.loads(config.read_text(encoding="utf-8")).get(
                    "min_confidence", threshold
                )
            )
        return cls(joblib.load(path), min_confidence=threshold)

    def predict(self, text: str) -> dict:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Intent input cannot be empty")
        if not any(term in text.casefold() for term in SECURITY_TERMS):
            return {"intent": "UNKNOWN", "confidence": 0.0, "supported": False}
        probabilities = self.pipeline.predict_proba([text])[0]
        best = int(probabilities.argmax())
        confidence = float(probabilities[best])
        if confidence < self.min_confidence:
            return {"intent": "UNKNOWN", "confidence": confidence, "supported": False}
        return {
            "intent": str(self.pipeline.classes_[best]),
            "confidence": confidence,
            "supported": True,
        }
