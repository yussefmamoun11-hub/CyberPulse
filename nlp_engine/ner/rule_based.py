"""Deterministic cybersecurity entity extraction baseline.

This is a transparent rule-based baseline, not a fine-tuned NER model. It
preserves exact character offsets and uses conservative patterns to avoid
inventing entities.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from nlp_engine.inference.interfaces import validate_ner_result
from nlp_engine.ner.schema import EntityMention, NERResult


@dataclass(frozen=True)
class _Candidate:
    start: int
    end: int
    text: str
    entity_type: str
    confidence: float
    priority: int


class RuleBasedNER:
    """Extract common security indicators and software/version mentions."""

    MODEL_NAME = "cyberpulse-rule-ner-v1"

    _PATTERNS: tuple[tuple[str, str, float, int], ...] = (
        (r"\bCVE-\d{4}-\d{4,}\b", "VULNERABILITY", 0.99, 120),
        (r"\bT\d{4}(?:\.\d{3})?\b", "MITRE_TECHNIQUE", 0.96, 110),
        (r"\bhttps?://[^\s<>\]\[\"']+", "URL", 0.97, 105),
        (r"(?<![\w.])(?:[A-Fa-f0-9]{64})(?![\w])", "SHA256", 0.99, 100),
        (r"(?<![\w.])(?:[A-Fa-f0-9]{40})(?![\w])", "SHA1", 0.98, 99),
        (r"(?<![\w.])(?:[A-Fa-f0-9]{32})(?![\w])", "MD5", 0.97, 98),
        (r"(?<![\w.])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![\w])", "DOMAIN", 0.88, 55),
        (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "EMAIL", 0.96, 90),
        (
            r"\bversion\s+(?P<value>v?\d+(?:\.\d+){1,3}(?:[._+-][A-Za-z0-9.-]+|p\d+)?)\b",
            "VERSION",
            0.91,
            80,
        ),
        (r"\bport\s+(?P<value>\d{1,5})\b", "NETWORK_PORT", 0.93, 85),
    )

    _SOFTWARE = (
        "Apache HTTP Server",
        "Windows Server",
        "Linux kernel",
        "Cisco IOS",
        "Kubernetes",
        "PostgreSQL",
        "OpenSSH",
        "FortiOS",
        "Cobalt Strike",
        "Microsoft SQL Server",
        "Microsoft Exchange",
        "Active Directory",
        "OpenSSL",
        "WordPress",
        "MongoDB",
        "MySQL",
        "Nginx",
        "nginx",
        "Docker",
        "Redis",
        "Ubuntu",
        "Debian",
        "CentOS",
        "Rocky Linux",
        "RHEL",
        "PHP",
        "Python",
        "Node.js",
        "Java",
        "Apache",
        "curl",
    )
    _THREATS = (
        "Lazarus Group",
        "LockBit",
        "APT29",
        "APT28",
        "FIN7",
        "Emotet",
        "Conti",
        "WannaCry",
        "TrickBot",
        "Mimikatz",
    )

    def predict(self, text: str) -> NERResult:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("NER input text cannot be empty")

        candidates: list[_Candidate] = []
        for pattern, label, confidence, priority in self._PATTERNS:
            for match in re.finditer(pattern, text, flags=re.IGNORECASE):
                value_match = match.groupdict().get("value")
                start, end = (
                    match.span("value") if value_match is not None else match.span()
                )
                value = text[start:end]
                if label == "URL":
                    while value and value[-1] in ".,;:!?)]}":
                        end -= 1
                        value = value[:-1]
                if not value:
                    continue
                if label == "NETWORK_PORT" and int(value) > 65535:
                    continue
                if label == "DOMAIN" and value.replace(".", "").isdigit():
                    continue
                candidates.append(
                    _Candidate(start, end, value, label, confidence, priority)
                )

        # Software names are longest-first so a specific name wins over a substring.
        software_pattern = re.compile(
            r"(?<![\w])(?:"
            + "|".join(
                re.escape(x) for x in sorted(self._SOFTWARE, key=len, reverse=True)
            )
            + r")(?![\w])",
            flags=re.IGNORECASE,
        )
        for match in software_pattern.finditer(text):
            candidates.append(
                _Candidate(*match.span(), match.group(), "SOFTWARE", 0.91, 75)
            )
            # A version immediately following a recognized product is a separate mention.
            tail = text[match.end() :]
            version_match = re.match(
                r"\s+(?:version\s+|v)?(?P<value>\d+(?:\.\d+){1,3}(?:[._+-][A-Za-z0-9.-]+|p\d+)?)\b",
                tail,
                flags=re.IGNORECASE,
            )
            if version_match:
                start, end = version_match.span("value")
                absolute_start = match.end() + start
                absolute_end = match.end() + end
                candidates.append(
                    _Candidate(
                        absolute_start,
                        absolute_end,
                        text[absolute_start:absolute_end],
                        "VERSION",
                        0.90,
                        82,
                    )
                )

        threat_pattern = re.compile(
            r"(?<![\w])(?:"
            + "|".join(
                re.escape(x) for x in sorted(self._THREATS, key=len, reverse=True)
            )
            + r")(?![\w])",
            flags=re.IGNORECASE,
        )
        for match in threat_pattern.finditer(text):
            candidates.append(
                _Candidate(
                    *match.span(), match.group(), "THREAT_ACTOR_OR_MALWARE", 0.90, 78
                )
            )

        # Validate IPv4 candidates separately; invalid dotted quads are discarded.
        ip_pattern = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])")
        for match in ip_pattern.finditer(text):
            try:
                ipaddress.ip_address(match.group())
            except ValueError:
                continue
            candidates.append(
                _Candidate(*match.span(), match.group(), "IP_ADDRESS", 0.98, 95)
            )

        # Highest-priority, non-overlapping spans are retained.
        selected: list[_Candidate] = []
        for item in sorted(
            candidates, key=lambda x: (x.start, -x.priority, -(x.end - x.start))
        ):
            if any(item.start < old.end and old.start < item.end for old in selected):
                continue
            selected.append(item)
        selected.sort(key=lambda x: (x.start, x.end))

        entities = [
            EntityMention(
                entity_id=f"entity-{index:04d}",
                text=item.text,
                entity_type=item.entity_type,
                start_char=item.start,
                end_char=item.end,
                confidence=item.confidence,
            )
            for index, item in enumerate(selected, start=1)
        ]
        result = NERResult(text=text, entities=entities, model_name=self.MODEL_NAME)
        validate_ner_result(result)
        return result
