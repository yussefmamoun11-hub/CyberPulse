from __future__ import annotations

import re
from pathlib import Path

import joblib

from nlp_engine.inference.interfaces import validate_relation_result
from nlp_engine.ner.schema import NERResult
from nlp_engine.relation_extraction.schema import (
    ExtractedRelation,
    RelationExtractionResult,
)

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = ROOT / "nlp_engine" / "models" / "relation_day2.joblib"
NO_RELATION = "NO_RELATION"
REQUIRED_RELATIONS = {
    "PRODUCT_AFFECTED_BY_VULNERABILITY",
    "VENDOR_PUBLISHES_PRODUCT",
    "VULNERABILITY_AFFECTS_VERSION",
    "ASSET_CONTAINS_COMPONENT",
    "COMPONENT_HAS_VERSION",
    "ADVISORY_DESCRIBES_VULNERABILITY",
    "FINDING_RELATES_TO_ASSET",
}


def pair_features(text: str, subject, object_) -> str:
    subject_before = subject.start_char <= object_.start_char
    left = subject if subject_before else object_
    right = object_ if subject_before else subject
    between = text[left.end_char : right.start_char]
    left_context = text[max(0, left.start_char - 35) : left.start_char]
    right_context = text[right.end_char : min(len(text), right.end_char + 35)]
    return " ".join(
        [
            f"SUBJECT_TYPE_{subject.entity_type}",
            f"OBJECT_TYPE_{object_.entity_type}",
            f"ORDER_{'SUBJECT_LEFT' if subject_before else 'SUBJECT_RIGHT'}",
            f"SUBJECT_TEXT_{subject.text.casefold()}",
            f"OBJECT_TEXT_{object_.text.casefold()}",
            f"BETWEEN {between.casefold()}",
            f"LEFT_CONTEXT {left_context.casefold()}",
            f"RIGHT_CONTEXT {right_context.casefold()}",
        ]
    )


class TrainedRelationExtractor:
    MODEL_NAME = "cyberpulse-logistic-relation-day2-v1"

    def __init__(self, model):
        self.model = model
        classes = {str(x) for x in self.model.classes_}
        if not REQUIRED_RELATIONS.issubset(classes) or NO_RELATION not in classes:
            raise ValueError(
                "Relation model does not contain every Day 2 relation class and NO_RELATION"
            )

    @classmethod
    def load(cls, model_path: str | Path = MODEL_PATH):
        path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(
                f"Relation model missing at {path}; run python -m nlp_engine.relation_extraction.train_day2"
            )
        return cls(joblib.load(path))

    @staticmethod
    def _rule_relation(sentence: str, first, second, between: str = ""):
        """Return a directed, typed relation only when its lexical cue is explicit."""
        types = {first.entity_type, second.entity_type}
        lowered = sentence.casefold()
        if types == {"SOFTWARE", "CVE"} and re.search(
            r"\b(affected by|vulnerable to|impacted by|impacted with|affects|impacts)\b",
            lowered,
        ):
            software = first if first.entity_type == "SOFTWARE" else second
            cve = first if first.entity_type == "CVE" else second
            return "PRODUCT_AFFECTED_BY_VULNERABILITY", software, cve
        if types == {"CVE", "VERSION"} and re.search(
            r"\b(affects|impacts|includes|affected version|impacted version)\b", lowered
        ):
            cve = first if first.entity_type == "CVE" else second
            version = first if first.entity_type == "VERSION" else second
            return "VULNERABILITY_AFFECTS_VERSION", cve, version
        if types == {"SOFTWARE", "VERSION"}:
            software = first if first.entity_type == "SOFTWARE" else second
            version = first if first.entity_type == "VERSION" else second
            # Adjacent version mentions ("Log4j 2.14.1") are an explicit
            # component-version association even without the word version.
            adjacent_version = (
                software.start_char < version.start_char and not between.strip()
            )
            if adjacent_version or re.search(
                r"\b(version|release|runs|installed at|records)\b", lowered
            ):
                return "COMPONENT_HAS_VERSION", software, version
        if types == {"ASSET", "SOFTWARE"} and re.search(
            r"\b(contains|installed on|belongs to|runs|hosts|has component)\b", lowered
        ):
            asset = first if first.entity_type == "ASSET" else second
            software = first if first.entity_type == "SOFTWARE" else second
            return "ASSET_CONTAINS_COMPONENT", asset, software
        if types == {"VENDOR", "PRODUCT"} and re.search(
            r"\b(publishes|published|maintains|released|manufacturer|vendor of)\b",
            lowered,
        ):
            vendor = first if first.entity_type == "VENDOR" else second
            product = first if first.entity_type == "PRODUCT" else second
            return "VENDOR_PUBLISHES_PRODUCT", vendor, product
        if types == {"ADVISORY", "CVE"} and re.search(
            r"\b(describes|documents|contains|reports|details for)\b", lowered
        ):
            advisory = first if first.entity_type == "ADVISORY" else second
            cve = first if first.entity_type == "CVE" else second
            return "ADVISORY_DESCRIBES_VULNERABILITY", advisory, cve
        if types == {"FINDING", "ASSET"} and re.search(
            r"\b(relates to|detected on|references|associated with|identified on)\b",
            lowered,
        ):
            finding = first if first.entity_type == "FINDING" else second
            asset = first if first.entity_type == "ASSET" else second
            return "FINDING_RELATES_TO_ASSET", finding, asset
        return None

    def predict(self, text: str, entities: NERResult) -> RelationExtractionResult:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Relation extraction input cannot be empty")
        if entities.text != text:
            raise ValueError("NER and relation input text must match exactly")
        # Keep decimal version dots (for example 9.0 and 1.2.3) inside the
        # sentence; splitting on every period loses entities after the decimal.
        sentence_pattern = r"(?:[^.!?\n]|(?<=\d)\.(?=\d))+(?:[.!?]+(?=\s|$)|$)|\n+"
        sentence_spans = list(re.finditer(sentence_pattern, text))
        best = {}
        for sentence in sentence_spans:
            evidence = text[sentence.start() : sentence.end()].strip()
            local = [
                e
                for e in entities.entities
                if e.start_char >= sentence.start() and e.end_char <= sentence.end()
            ]
            for index, first in enumerate(local):
                for second in local[index + 1 :]:
                    if abs(first.start_char - second.start_char) > 180:
                        continue
                    left = first if first.start_char <= second.start_char else second
                    right = second if left is first else first
                    between = text[left.end_char : right.start_char]
                    rule = self._rule_relation(evidence, first, second, between)
                    if rule is not None:
                        label, subject, object_ = rule
                        best[(subject.entity_id, object_.entity_id)] = (
                            0.99,
                            subject,
                            object_,
                            label,
                            evidence,
                        )
                        continue
                    # A lookup/query linking software "for" a CVE is not proof
                    # that the software is affected. Do not let the learned model
                    # turn a question into a confirmed impact relation.
                    query_only_cve_pair = (
                        {first.entity_type, second.entity_type} == {"SOFTWARE", "CVE"}
                        and re.search(r"\bfor\b", between, flags=re.IGNORECASE)
                        and re.search(
                            r"\b(analy[sz]e|check|assess|investigate|review|scan|look\s*up)\b",
                            evidence,
                            flags=re.IGNORECASE,
                        )
                    )
                    if query_only_cve_pair:
                        continue
                    # The learned classifier remains available for patterns not
                    # represented by the explicit high-precision relation rules.
                    feature = pair_features(text, first, second)
                    probabilities = self.model.predict_proba([feature])[0]
                    class_index = int(probabilities.argmax())
                    label = str(self.model.classes_[class_index])
                    confidence = float(probabilities[class_index])
                    if label == NO_RELATION or confidence < 0.78:
                        continue
                    expected = {
                        "PRODUCT_AFFECTED_BY_VULNERABILITY": {"SOFTWARE", "CVE"},
                        "VENDOR_PUBLISHES_PRODUCT": {"VENDOR", "PRODUCT"},
                        "VULNERABILITY_AFFECTS_VERSION": {"CVE", "VERSION"},
                        "ASSET_CONTAINS_COMPONENT": {"ASSET", "SOFTWARE"},
                        "COMPONENT_HAS_VERSION": {"SOFTWARE", "VERSION"},
                        "ADVISORY_DESCRIBES_VULNERABILITY": {"ADVISORY", "CVE"},
                        "FINDING_RELATES_TO_ASSET": {"FINDING", "ASSET"},
                    }.get(label)
                    if expected != {first.entity_type, second.entity_type}:
                        continue
                    if label == "PRODUCT_AFFECTED_BY_VULNERABILITY":
                        subject = first if first.entity_type == "SOFTWARE" else second
                        object_ = first if first.entity_type == "CVE" else second
                    elif label == "VENDOR_PUBLISHES_PRODUCT":
                        subject = first if first.entity_type == "VENDOR" else second
                        object_ = first if first.entity_type == "PRODUCT" else second
                    elif label == "VULNERABILITY_AFFECTS_VERSION":
                        subject = first if first.entity_type == "CVE" else second
                        object_ = first if first.entity_type == "VERSION" else second
                    elif label == "ASSET_CONTAINS_COMPONENT":
                        subject = first if first.entity_type == "ASSET" else second
                        object_ = first if first.entity_type == "SOFTWARE" else second
                    elif label == "COMPONENT_HAS_VERSION":
                        subject = first if first.entity_type == "SOFTWARE" else second
                        object_ = first if first.entity_type == "VERSION" else second
                    elif label == "ADVISORY_DESCRIBES_VULNERABILITY":
                        subject = first if first.entity_type == "ADVISORY" else second
                        object_ = first if first.entity_type == "CVE" else second
                    else:
                        subject = first if first.entity_type == "FINDING" else second
                        object_ = first if first.entity_type == "ASSET" else second
                    key = (subject.entity_id, object_.entity_id)
                    if key not in best or confidence > best[key][0]:
                        best[key] = (confidence, subject, object_, label, evidence)
        relations = []
        for confidence, subject, object_, label, evidence in sorted(
            best.values(), key=lambda x: (x[1].start_char, x[2].start_char)
        ):
            relations.append(
                ExtractedRelation(
                    relation_id=f"relation-{len(relations) + 1:04d}",
                    subject_entity_id=subject.entity_id,
                    relation_type=label,
                    object_entity_id=object_.entity_id,
                    confidence=confidence,
                    evidence=evidence or text,
                )
            )
        result = RelationExtractionResult(
            text=text, relations=relations, model_name=self.MODEL_NAME
        )
        validate_relation_result(result, entities)
        return result
