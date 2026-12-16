from __future__ import annotations

import json
import os
import re
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path
from typing import Literal

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field, model_validator

from nlp_engine.matching.schema import (
    SoftwareComponent,
    VulnerabilityMatchInput,
    VulnerabilityMatchResult,
)


class ApplicabilityRule(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    vulnerability_id: str = Field(min_length=1)
    product_name: str = Field(min_length=1)
    vendor: str | None = None
    ecosystem: str | None = None
    product_identifier: str | None = None
    version_scheme: Literal["pep440", "semver"] | None = None
    version_exact: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    status: Literal["affected", "not_affected"]
    confidence: float = Field(default=0.95, ge=0.0, le=1.0)
    evidence: str = Field(min_length=1)
    source_reference: str = Field(default="project-authored-rule", min_length=1)
    complete_affected_range: bool = False

    @model_validator(mode="after")
    def validate_range(self):
        bounds = [
            self.version_exact,
            self.version_start_including,
            self.version_start_excluding,
            self.version_end_including,
            self.version_end_excluding,
        ]
        if not any(bounds):
            raise ValueError(
                "An exact version or at least one version bound is required"
            )
        if self.version_exact and any(bounds[1:]):
            raise ValueError("version_exact cannot be combined with range bounds")
        if self.version_start_including and self.version_start_excluding:
            raise ValueError("Choose only one lower-bound mode")
        if self.version_end_including and self.version_end_excluding:
            raise ValueError("Choose only one upper-bound mode")
        try:
            scheme = self.version_scheme or "pep440"
            for value in bounds:
                if value:
                    parse_version(value, scheme)
            lower = (
                parse_version(
                    self.version_start_including or self.version_start_excluding, scheme
                )
                if (self.version_start_including or self.version_start_excluding)
                else None
            )
            upper = (
                parse_version(
                    self.version_end_including or self.version_end_excluding, scheme
                )
                if (self.version_end_including or self.version_end_excluding)
                else None
            )
            if lower is not None and upper is not None and lower >= upper:
                raise ValueError(
                    "The lower version bound must be less than the upper version bound"
                )
        except InvalidVersion as exc:
            raise ValueError(
                "Applicability rule contains an unsupported version boundary"
            ) from exc
        return self


def normalize(value: str | None) -> str | None:
    """Return a conservative comparison key; this does not resolve product aliases."""
    if not value:
        return None
    normalized = unicodedata.normalize("NFKC", value).casefold()
    normalized = re.sub(r"[\s_-]+", " ", normalized).strip()
    return normalized or None


def similarity(left: str | None, right: str | None) -> float:
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, normalize(left) or "", normalize(right) or "").ratio()


def parse_version(value: str, scheme: str = "pep440") -> Version:
    cleaned = value.strip()
    if scheme == "pep440":
        return Version(cleaned)
    if scheme == "semver":
        match = re.fullmatch(
            r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
            r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?",
            cleaned,
        )
        if not match:
            raise InvalidVersion(cleaned)
        major, minor, patch, prerelease = match.groups()
        normalized = f"{major}.{minor}.{patch}"
        if prerelease:
            parts = prerelease.split(".")
            label = parts[0].casefold()
            number = parts[1] if len(parts) > 1 and parts[1].isdigit() else "0"
            if label in {"alpha", "a"}:
                normalized += f"a{number}"
            elif label in {"beta", "b"}:
                normalized += f"b{number}"
            elif label in {"rc", "pre", "preview"}:
                normalized += f"rc{number}"
            elif label.isdigit():
                normalized += f".dev{label}"
            else:
                raise InvalidVersion(cleaned)
        return Version(normalized)
    raise InvalidVersion(f"Unsupported version scheme: {scheme}")


def infer_version_scheme(
    ecosystem: str | None, component_scheme: str | None, rule_scheme: str | None
) -> str:
    if component_scheme and rule_scheme and component_scheme != rule_scheme:
        raise InvalidVersion("Component and advisory version schemes conflict")
    if component_scheme or rule_scheme:
        return component_scheme or rule_scheme or "pep440"
    normalized = (ecosystem or "").strip().casefold()
    if normalized in {
        "npm",
        "node",
        "node.js",
        "go",
        "golang",
        "maven",
        "cargo",
        "nuget",
        "semver",
    }:
        return "semver"
    if normalized in {
        "debian",
        "deb",
        "ubuntu",
        "apt",
        "rpm",
        "rhel",
        "redhat",
        "centos",
        "fedora",
        "alpine",
        "apk",
    } or normalized.startswith(
        ("debian:", "ubuntu:", "rhel:", "red hat:", "centos:", "fedora:", "alpine:")
    ):
        raise InvalidVersion(
            f"Native {ecosystem} version ordering is not supported by this matcher"
        )
    return "pep440"


class VulnerabilityApplicabilityMatcher:
    """Fail-closed four-state matcher; only explicit evidence can prove a status."""

    def __init__(self, rules: list[ApplicabilityRule] | None = None):
        self.rules = list(rules or [])

    @classmethod
    def from_json(cls, path: str | Path | None = None):
        selected = Path(
            path
            or os.getenv(
                "CYBERPULSE_APPLICABILITY_RULES",
                "nlp_engine/data/applicability_rules.json",
            )
        )
        if not selected.exists():
            return cls([])
        raw = json.loads(selected.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise TypeError("Applicability rule file must contain a JSON array")
        return cls([ApplicabilityRule.model_validate(item) for item in raw])

    def evaluate(
        self, request: VulnerabilityMatchInput
    ) -> list[VulnerabilityMatchResult]:
        results = []
        for vulnerability_id in request.vulnerability_ids:
            for component in request.components:
                results.append(self._evaluate_one(vulnerability_id, component))
        return results

    def _evaluate_one(
        self, vulnerability_id: str, component: SoftwareComponent
    ) -> VulnerabilityMatchResult:
        candidates = [
            r
            for r in self.rules
            if r.vulnerability_id.casefold() == vulnerability_id.casefold()
        ]
        if not candidates:
            return self._result(
                vulnerability_id,
                component,
                "unknown",
                0.0,
                "No verified advisory rule exists for this vulnerability.",
            )

        exact = []
        ambiguous_identity = False
        for rule in candidates:
            if rule.product_identifier and component.product_identifier:
                if (
                    rule.product_identifier.casefold()
                    != component.product_identifier.casefold()
                ):
                    continue
            elif rule.product_identifier and not component.product_identifier:
                ambiguous_identity = True
                continue
            product_key = normalize(rule.product_name)
            component_key = normalize(component.product_name)
            if product_key != component_key:
                if similarity(rule.product_name, component.product_name) >= 0.82:
                    ambiguous_identity = True
                continue
            if rule.vendor:
                if not component.vendor:
                    ambiguous_identity = True
                    continue
                if normalize(rule.vendor) != normalize(component.vendor):
                    if similarity(rule.vendor, component.vendor) >= 0.82:
                        ambiguous_identity = True
                    continue
            if rule.ecosystem:
                if not component.ecosystem:
                    ambiguous_identity = True
                    continue
                if normalize(rule.ecosystem) != normalize(component.ecosystem):
                    continue
            exact.append(rule)

        if not exact:
            status = "needs_review" if ambiguous_identity else "unknown"
            explanation = (
                "Product identity, vendor, ecosystem or product identifier needs analyst review."
                if ambiguous_identity
                else "No advisory rule matches this exact product identity; a different product is not assumed equivalent."
            )
            return self._result(vulnerability_id, component, status, 0.0, explanation)

        if not component.version:
            return self._result(
                vulnerability_id,
                component,
                "unknown",
                0.0,
                "The installed version is missing, so applicability cannot be determined.",
            )
        matching = []
        invalid_rule = False
        scheme_conflict = False
        for rule in exact:
            try:
                scheme = infer_version_scheme(
                    component.ecosystem, component.version_scheme, rule.version_scheme
                )
                current = parse_version(component.version, scheme)
                if self._version_matches(rule, current, scheme):
                    matching.append(rule)
            except InvalidVersion:
                invalid_rule = True
                scheme_conflict = True
        if invalid_rule:
            return self._result(
                vulnerability_id,
                component,
                "needs_review",
                0.0,
                "The installed version, ecosystem scheme or advisory boundary could not be parsed safely."
                if scheme_conflict
                else "An advisory version boundary could not be parsed safely.",
            )

        if matching:
            statuses = {rule.status for rule in matching}
            evidence = [rule.evidence for rule in matching]
            references = [rule.source_reference for rule in matching]
            if len(statuses) > 1:
                return self._result(
                    vulnerability_id,
                    component,
                    "needs_review",
                    0.0,
                    "Conflicting source rules disagree about this product version.",
                    evidence,
                    references,
                )
            confidence = min(rule.confidence for rule in matching)
            status = next(iter(statuses))
            explanation = f"{len(matching)} explicit source rule(s) match {component.product_name} {component.version}."
            return self._result(
                vulnerability_id,
                component,
                status,
                confidence,
                explanation,
                evidence,
                references,
            )

        if any(
            rule.complete_affected_range and rule.status == "affected" for rule in exact
        ):
            evidence = [rule.evidence for rule in exact]
            references = [rule.source_reference for rule in exact]
            confidence = min(rule.confidence for rule in exact)
            return self._result(
                vulnerability_id,
                component,
                "not_affected",
                confidence,
                "The source marks its affected version range as complete, and the installed version is outside that range.",
                evidence,
                references,
            )
        return self._result(
            vulnerability_id,
            component,
            "unknown",
            0.0,
            "The installed version is outside listed ranges, but the source does not establish that the affected range is exhaustive.",
        )

    @staticmethod
    def _version_matches(
        rule: ApplicabilityRule, current: Version, scheme: str
    ) -> bool:
        if rule.version_exact is not None:
            return current == parse_version(rule.version_exact, scheme)
        if rule.version_start_including and current < parse_version(
            rule.version_start_including, scheme
        ):
            return False
        if rule.version_start_excluding and current <= parse_version(
            rule.version_start_excluding, scheme
        ):
            return False
        if rule.version_end_including and current > parse_version(
            rule.version_end_including, scheme
        ):
            return False
        return not (
            rule.version_end_excluding
            and current >= parse_version(rule.version_end_excluding, scheme)
        )

    @staticmethod
    def _result(
        vulnerability_id,
        component,
        status,
        confidence,
        explanation,
        evidence=None,
        references=None,
    ):
        return VulnerabilityMatchResult(
            vulnerability_id=vulnerability_id,
            component=component,
            status=status,
            confidence=confidence,
            evidence=list(evidence or []),
            source_references=list(references or []),
            explanation=explanation,
        )
