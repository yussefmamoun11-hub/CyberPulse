from __future__ import annotations

import json
from pathlib import Path

import spacy

from nlp_engine.inference.interfaces import validate_ner_result
from nlp_engine.ner.schema import EntityMention, NERResult

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = ROOT / "nlp_engine" / "models" / "cyberpulse_ner_day2"
SUPPORTED_LABELS = {
    "SOFTWARE",
    "VENDOR",
    "PRODUCT",
    "VERSION",
    "CVE",
    "TECHNOLOGY",
    "OPERATING_SYSTEM",
    "VULNERABILITY_TYPE",
    "THREAT_ACTOR",
    "MALWARE",
    "SECURITY_CONCEPT",
    "ASSET",
    "ADVISORY",
    "FINDING",
}


CONTEXT_RULES_PATH = Path(__file__).with_name("contextual_templates.json")
try:
    _context_payload = json.loads(CONTEXT_RULES_PATH.read_text(encoding="utf-8"))
    if _context_payload.get("schema") != "cyberpulse-context-templates-v1":
        raise ValueError("Unsupported contextual NER rules schema")
    CONTEXTUAL_TEMPLATES = _context_payload.get("rules", [])
    if not isinstance(CONTEXTUAL_TEMPLATES, list):
        raise TypeError("Contextual NER rules must be a list")
except FileNotFoundError:
    CONTEXTUAL_TEMPLATES = []


class TrainedCyberNER:
    """spaCy pretrained-model fine-tune wrapper with exact character offsets."""

    MODEL_NAME = "cyberpulse-spacy-ner-day2-v1"

    def __init__(self, nlp):
        self.nlp = nlp

    @classmethod
    def load(cls, model_path: str | Path = MODEL_PATH):
        path = Path(model_path)
        if not path.is_dir():
            raise FileNotFoundError(
                f"Fine-tuned NER model missing at {path}; run python -m nlp_engine.ner.train_day2"
            )
        return cls(spacy.load(path))

    def predict(self, text: str) -> NERResult:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("NER input text cannot be empty")
        doc = self.nlp(text)
        candidates = []
        for span in doc.ents:
            if span.label_ in SUPPORTED_LABELS and span.text.strip():
                candidates.append(
                    (span.start_char, span.end_char, span.label_, 0.80, 20)
                )

        # High-precision security identifiers/products supplement the fine-tuned
        # statistical model; exact offsets are always taken from the input string.
        fallback_patterns = [
            (
                r"(?<![\w])Apache\s+Log4j(?:\s+Core)?(?![\w])",
                "SOFTWARE",
                0.995,
                125,
            ),
            (r"\bCVE-\d{4}-\d{4,}\b", "CVE", 0.99, 120),
            (r"\bGHSA-[A-Za-z0-9-]{8,}\b", "ADVISORY", 0.97, 110),
            (r"\b(?:FND|FINDING)-[A-Za-z0-9-]+\b", "FINDING", 0.95, 105),
            (
                r"(?<![\w])(?:Apache HTTP Server|Apache Tomcat|OpenSSH|PostgreSQL|OpenSSL|Redis|Apache|MongoDB)(?![\w])",
                "SOFTWARE",
                0.93,
                95,
            ),
            (r"\bversion\s+(?P<value>v?\d+(?:\.\d+){1,3})\b", "VERSION", 0.90, 90),
            (
                r"(?<![\w])(?:web-prod-\d+|db-server-\d+|workstation-\d+|app-cluster-[a-z]|edge-firewall-\d+|mail-gateway-\d+|linux-host-\d+|api-node-\d+)(?![\w])",
                "ASSET",
                0.92,
                85,
            ),
        ]
        import re

        for pattern, label, confidence, priority in fallback_patterns:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                start, end = (
                    match.span("value")
                    if "value" in match.groupdict() and match.group("value")
                    else match.span()
                )
                candidates.append((start, end, label, confidence, priority))

        # Value-agnostic contextual extraction for the reviewed cybersecurity
        # sentence templates. These rules encode contexts, never entity aliases.
        contextual_candidates = []
        contextual_ranges = []
        for rule in CONTEXTUAL_TEMPLATES:
            label = rule.get("label")
            if label not in SUPPORTED_LABELS:
                continue
            matcher = re.compile(
                re.escape(rule["prefix"])
                + r"(?P<value>[^;\r\n]+?)"
                + re.escape(rule["suffix"]),
                flags=re.IGNORECASE,
            )
            for match in matcher.finditer(text):
                start, end = match.span("value")
                value = text[start:end]
                if not value or value != value.strip() or end <= start:
                    continue
                contextual_candidates.append((start, end, label, 0.995, 130))
                contextual_ranges.append(match.span())

        # For an exact recognized template, prefer its contextual parse and
        # suppress conflicting statistical/legacy candidates inside that span.
        if contextual_ranges:
            candidates = [
                item for item in candidates
                if not any(item[0] < right and left < item[1] for left, right in contextual_ranges)
            ]
            candidates.extend(contextual_candidates)

        selected = []
        for candidate in sorted(
            # Resolve overlaps by confidence/priority before source position: a
            # precise identifier or product rule must beat a broad model span
            # that happens to begin earlier (for example "Analyze Apache").
            candidates, key=lambda item: (-item[4], item[0], -(item[1] - item[0]))
        ):
            if (
                candidate[0] < 0
                or candidate[1] > len(text)
                or candidate[1] <= candidate[0]
            ):
                continue
            if any(candidate[0] < old[1] and old[0] < candidate[1] for old in selected):
                continue
            selected.append(candidate)
        selected.sort(key=lambda item: (item[0], item[1]))
        entities = [
            EntityMention(
                entity_id=f"entity-{index:04d}",
                text=text[start:end],
                entity_type=label,
                start_char=start,
                end_char=end,
                confidence=confidence,
            )
            for index, (start, end, label, confidence, _priority) in enumerate(
                selected, start=1
            )
        ]
        result = NERResult(text=text, entities=entities, model_name=self.MODEL_NAME)
        validate_ner_result(result)
        return result
