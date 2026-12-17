from __future__ import annotations

from functools import lru_cache

from nlp_engine.context.manager import ConversationContextManager
from nlp_engine.intent.day2_classifier import Day2IntentClassifier
from nlp_engine.intent.domain_classifier import DomainClassifier
from nlp_engine.matching.engine import VulnerabilityApplicabilityMatcher
from nlp_engine.ner.trained_model import TrainedCyberNER
from nlp_engine.relation_extraction.trained_model import TrainedRelationExtractor

MODEL_ID = "cyberpulse-nlp-domain-v4-intent-day2-ner-day2-relations-day2"


@lru_cache(maxsize=1)
def build_pipeline():
    return {
        "domain": DomainClassifier.load(),
        "intent": Day2IntentClassifier.load(),
        "ner": TrainedCyberNER.load(),
        "relations": TrainedRelationExtractor.load(),
        "context": ConversationContextManager(),
        "matching": VulnerabilityApplicabilityMatcher.from_json(),
    }
