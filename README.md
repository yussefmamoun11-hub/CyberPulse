# CyberPulse

CyberPulse is a cybersecurity intelligence platform. This repository contains the backend and platform foundation, with NLP developed on its separate engineering branch.

## Project Structure

- `backend/` — FastAPI application, SQLAlchemy models, Pydantic schemas, Alembic migrations, and `pytest` suite.
- `docs/` — integration contract, dataset rights review, and platform documentation.
- `.github/workflows/backend-ci.yml` — automated Backend migration, test, and Compose checks.

## Requirements

- Docker Desktop with Docker Compose
- Python 3.11+
- PostgreSQL 16 (provided through Docker Compose)

## Environment Setup

Create your local environment file:

```bash
cp .env.example .env
```

Update the values in `.env` if needed.

**Never commit `.env` or real credentials to GitHub.**

## Run with Docker

Build and start the backend and database:

```bash
docker compose up --build -d
docker compose ps
docker compose exec api alembic upgrade head
docker compose logs -f api
```

Stop services:

```bash
docker compose down
```

To stop services and remove the database volume as well:

```bash
docker compose down -v
```

**Warning:** the `-v` option deletes persisted PostgreSQL data.

## Local Backend Development

```bash
cd backend
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

Make sure the root `.env` points to your local database before running migrations or tests.

## API Endpoints

When the API is running:

- Root: http://localhost:8000/
- Health check: http://localhost:8000/health
- Swagger UI: http://localhost:8000/docs
- OpenAPI schema: http://localhost:8000/openapi.json

The current API foundation includes the root and database health-check endpoints.

## Database

The initial migration creates **13 application tables**. Alembic also creates its own `alembic_version` tracking table, making **14 tables total** in a freshly migrated database.

Check for model changes not yet reflected in migrations:

```bash
cd backend
alembic check
```

## Tests

```bash
cd backend
pytest -v
```

The test suite covers application startup, OpenAPI availability, database health checks, initial migration tables, an asset CRUD cycle, and NLP adapter/context mapping contracts.

## Branch Ownership

- Backend/platform: `basel/platform-engineering`
- NLP engine: `yussef/nlp-engineering`

Keep ownership changes on their respective branches. Do not merge the two branches as part of Day 1 contract synchronization; use the shared [integration contract](docs/DAY1_INTEGRATION_CONTRACT.md).
