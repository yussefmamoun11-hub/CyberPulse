from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError

from app.database.session import SessionLocal, engine, get_db
from app.main import app
from app.models import Asset

client = TestClient(app)


def test_app_startup_and_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "Welcome to CyberPulse API"}


def test_openapi_schema_available():
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "CyberPulse API"
    assert "/health" in schema["paths"]


def test_health_check_connected():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "database": "connected"}


def test_health_check_when_db_unavailable():
    class BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise SQLAlchemyError("simulated database outage")

        def close(self):
            pass

    def override_get_db():
        db = BrokenSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        response = client.get("/health")
        assert response.status_code == 503
        assert response.json()["detail"]["status"] == "unhealthy"
        assert response.json()["detail"]["database"] == "disconnected"
    finally:
        app.dependency_overrides.clear()


def test_database_connection_and_initial_migration_tables():
    with engine.connect() as conn:
        scalar = conn.execute(text("SELECT 1")).scalar()
        assert scalar == 1

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected_tables = {
        "alembic_version",
        "users",
        "assets",
        "technologies",
        "software_versions",
        "threat_intelligence_sources",
        "vulnerabilities",
        "findings",
        "evidence",
        "conversations",
        "messages",
        "alerts",
        "remediation_records",
        "verification_records",
    }
    assert expected_tables.issubset(tables)


def test_crud_cycle_on_asset_and_cleanup():
    db = SessionLocal()
    try:
        db.query(Asset).filter(Asset.name == "pytest-temp-asset-01").delete()
        db.commit()

        asset = Asset(
            name="pytest-temp-asset-01",
            asset_type="server",
            environment="staging",
            criticality="high",
            description="Temporary test asset",
        )
        db.add(asset)
        db.commit()
        db.refresh(asset)

        assert asset.id is not None
        assert asset.name == "pytest-temp-asset-01"

        fetched = db.query(Asset).filter(Asset.id == asset.id).first()
        assert fetched is not None
        assert fetched.criticality == "high"

        fetched.criticality = "low"
        db.commit()
        db.refresh(fetched)
        assert fetched.criticality == "low"

        db.delete(fetched)
        db.commit()

        deleted = db.query(Asset).filter(Asset.id == asset.id).first()
        assert deleted is None
    finally:
        db.close()