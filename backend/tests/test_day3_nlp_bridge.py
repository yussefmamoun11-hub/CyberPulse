from app.services.day3_nlp_bridge import (
    ecosystem_hint,
    extract_cve_ids,
    _verification_outcome,
    _load_software_versions,
    _latest_completed_remediation,
)


def test_extract_cve_ids_deduplicates_and_normalizes():
    assert extract_cve_ids("Check cve-2021-44228 and CVE-2021-44228", None) == ["CVE-2021-44228"]


def test_extract_cve_ids_uses_existing_conversation_cve():
    assert extract_cve_ids("What about this asset?", "CVE-2021-44228") == ["CVE-2021-44228"]


def test_ecosystem_hint_only_uses_explicit_package_coordinates():
    assert ecosystem_hint("org.apache.logging.log4j:log4j-core", "library") == "Maven"
    assert ecosystem_hint("Apache HTTP Server", "web_server") is None
    assert ecosystem_hint("Nginx", "web_server") is None



def test_verification_outcome_requires_technical_evidence():
    # An NLP response alone must never mark a finding as fixed.
    assert _verification_outcome(
        "verified",
        technical_check_passed=False,
        technical_evidence_reference=None,
        observed_version=None,
        expected_fixed_version=None,
    ) == "NEEDS_REVIEW"

    # The positive path is available only when every technical evidence field is present.
    assert _verification_outcome(
        "verified",
        technical_check_passed=True,
        technical_evidence_reference="scanner://run/123",
        observed_version="2.17.1",
        expected_fixed_version="2.17.1",
    ) == "VERIFIED_FIXED"


def test_software_version_loader_does_not_truncate_after_eight():
    expected = [object() for _ in range(12)]

    class FakeQuery:
        def options(self, *args):
            return self

        def filter(self, *args):
            return self

        def order_by(self, *args):
            return self

        def all(self):
            return expected

    class FakeDB:
        def query(self, model):
            assert model.__name__ == "SoftwareVersion"
            return FakeQuery()

    loaded = _load_software_versions(FakeDB(), asset_id=77)
    assert loaded == expected
    assert len(loaded) == 12


def test_verification_links_only_to_completed_remediation_with_timestamp():
    completed = object()

    class FakeQuery:
        filters = ()
        ordering = ()

        def filter(self, *criteria):
            self.filters = criteria
            return self

        def order_by(self, *criteria):
            self.ordering = criteria
            return self

        def first(self):
            return completed

    query = FakeQuery()

    class FakeDB:
        def query(self, model):
            assert model.__name__ == "RemediationRecord"
            return query

    result = _latest_completed_remediation(FakeDB(), finding_id=123)
    assert result is completed
    assert len(query.filters) == 3
    rendered_filters = [str(item.compile(compile_kwargs={"literal_binds": True})) for item in query.filters]
    assert any("status" in item and "completed" in item for item in rendered_filters)
    assert any("completed_at IS NOT NULL" in item for item in rendered_filters)
    assert len(query.ordering) == 2
