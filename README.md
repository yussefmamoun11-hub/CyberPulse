CyberPulse

CyberPulse is a cybersecurity intelligence platform. This repository contains the backend and platform foundation, with NLP and frontend components developed separately.

Project Structure

CyberPulse/
├── backend/
│   ├── app/
│   │   ├── core/
│   │   ├── database/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   └── main.py
│   ├── alembic/
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
├── nlp_engine/
├── shared/
├── infrastructure/
├── docs/
├── docker-compose.yml
└── .env.example

Requirements

* Docker Desktop with Docker Compose
* Python 3.11+ for local development
* PostgreSQL 16 (provided through Docker Compose)

Environment Setup

Create your local environment file:

cp .env.example .env

Update the values in .env if needed.

Important: Never commit .env or real credentials to GitHub.

Run with Docker

Build and start the backend and database:

docker compose up --build -d

Check running services:

docker compose ps

Apply database migrations:

docker compose exec api alembic upgrade head

View API logs:

docker compose logs -f api

Stop services:

docker compose down

To stop services and remove the database volume as well:

docker compose down -v

Warning: The -v option deletes the persisted PostgreSQL data.

Local Backend Development

Create and activate a virtual environment:

cd backend
python3 -m venv venv
source venv/bin/activate

Install dependencies:

pip install -r requirements.txt

Make sure PostgreSQL is running and DATABASE_URL in the root .env points to the local database.

Run migrations:

alembic upgrade head

Start FastAPI:

uvicorn app.main:app --reload

API Endpoints

When the API is running:

* Root: http://localhost:8000/
* Health check: http://localhost:8000/health
* Swagger UI: http://localhost:8000/docs
* OpenAPI schema: http://localhost:8000/openapi.json

The current API foundation includes the root and database health-check endpoints.

Database

The backend uses:

* PostgreSQL 16
* SQLAlchemy ORM
* Alembic migrations

The initial migration creates 13 tables covering users, assets, technologies, software versions, threat intelligence sources, vulnerabilities, findings, evidence, conversations, messages, alerts, remediation records, and verification records.

Check for model changes not yet reflected in migrations:

alembic check

Tests

Run the backend test suite:

pytest -v

The current test suite covers application startup, OpenAPI availability, database health checks, initial migration tables, and an asset CRUD cycle.

Development Branch

Platform engineering work is maintained on:

basel/platform-engineering

Keep secrets out of commits and avoid pushing directly to main.