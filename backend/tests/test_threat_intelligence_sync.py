
import importlib

from app.services.threat_intelligence.errors import ProviderError


sync_module = importlib.import_module(
    "app.services.threat_intelligence.sync"
)


class FakeDB:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class SuccessfulProvider:
    def __init__(self):
        self.closed = False

    def fetch(self):
        return [{"native_id": "NVD-1"}]

    def close(self):
        self.closed = True


class ConstructorFailureProvider:
    def __init__(self):
        raise ProviderError("Initialization failed")


class FetchFailureProvider:
    def __init__(self):
        self.closed = False

    def fetch(self):
        raise ProviderError("Fetch failed")

    def close(self):
        self.closed = True


class PersistenceFailureProvider:
    def __init__(self):
        self.closed = False

    def fetch(self):
        return [{"native_id": "CISA-1"}]

    def close(self):
        self.closed = True


class FakeOSVProvider:
    def __init__(self):
        self.closed = False

    def query_batch(self, queries):
        return [
            [{"native_id": "OSV-1"}],
            None,
            {"native_id": "OSV-2"},
        ]

    def close(self):
        self.closed = True


def test_constructor_failure_does_not_stop_other_providers(
    monkeypatch,
):
    db = FakeDB()
    persisted = []

    monkeypatch.setattr(
        sync_module,
        "PROVIDER_CLASSES",
        [
            ("NVD", ConstructorFailureProvider),
            ("CISA KEV", SuccessfulProvider),
        ],
    )

    monkeypatch.setattr(
        sync_module,
        "persist_advisories",
        lambda session, name, records: (
            persisted.append((name, records)) or {"inserted": 1}
        ),
    )

    results = sync_module.sync_all_providers(
        session_factory=lambda: db
    )

    assert results["NVD"]["status"] == "failed"
    assert results["CISA KEV"]["status"] == "success"
    assert len(persisted) == 1
    assert persisted[0][0] == "CISA KEV"
    assert db.closed is True


def test_fetch_failure_does_not_stop_other_providers(
    monkeypatch,
):
    db = FakeDB()
    successful_provider = SuccessfulProvider()

    monkeypatch.setattr(
        sync_module,
        "PROVIDER_CLASSES",
        [
            ("NVD", FetchFailureProvider),
            ("CISA KEV", lambda: successful_provider),
        ],
    )

    monkeypatch.setattr(
        sync_module,
        "persist_advisories",
        lambda session, name, records: {"inserted": 1},
    )

    results = sync_module.sync_all_providers(
        session_factory=lambda: db
    )

    assert results["NVD"]["status"] == "failed"
    assert results["CISA KEV"]["status"] == "success"
    assert db.closed is True
    assert successful_provider.closed is True


def test_persistence_failure_does_not_stop_other_providers(
    monkeypatch,
):
    db = FakeDB()

    monkeypatch.setattr(
        sync_module,
        "PROVIDER_CLASSES",
        [
            ("NVD", PersistenceFailureProvider),
            ("CISA KEV", SuccessfulProvider),
        ],
    )

    def fake_persist(session, provider_name, records):
        if provider_name == "NVD":
            raise RuntimeError("Database persistence failed")

        return {"inserted": 1}

    monkeypatch.setattr(
        sync_module,
        "persist_advisories",
        fake_persist,
    )

    results = sync_module.sync_all_providers(
        session_factory=lambda: db
    )

    assert results["NVD"]["status"] == "failed"
    assert results["CISA KEV"]["status"] == "success"
    assert db.closed is True


def test_osv_is_skipped_without_queries(monkeypatch):
    class OSVShouldNotInitialize:
        def __init__(self):
            raise AssertionError(
                "OSV should not initialize without queries"
            )

    monkeypatch.setattr(
        sync_module,
        "PROVIDER_CLASSES",
        [("OSV", OSVShouldNotInitialize)],
    )

    results = sync_module.sync_all_providers()

    assert results["OSV"]["status"] == "skipped"
    assert "package queries" in results["OSV"]["reason"]


def test_osv_batch_results_are_flattened_and_persisted(
    monkeypatch,
):
    db = FakeDB()
    persisted = []

    monkeypatch.setattr(
        sync_module,
        "PROVIDER_CLASSES",
        [("OSV", FakeOSVProvider)],
    )

    monkeypatch.setattr(
        sync_module,
        "persist_advisories",
        lambda session, name, records: (
            persisted.extend(records) or {"inserted": len(records)}
        ),
    )

    results = sync_module.sync_all_providers(
        osv_queries=[{"package": {"name": "requests"}}],
        session_factory=lambda: db,
    )

    assert results["OSV"]["status"] == "success"
    assert results["OSV"]["inserted"] == 2
    assert [item["native_id"] for item in persisted] == [
        "OSV-1",
        "OSV-2",
    ]
    assert db.closed is True
