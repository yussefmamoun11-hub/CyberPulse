# CyberPulse

Cybersecurity Intelligence Platform backend and platform foundation (`basel/platform-engineering`).

## Project Structure

- `backend/` — FastAPI application, SQLAlchemy models, Pydantic schemas, Alembic migrations, and `pytest` suite.
- `nlp_engine/` — NLP pipeline, intent classification, NER, relation extraction, and vulnerability matching logic.
- `frontend/` — Dashboard and chatbot user interface.
- `shared/` — Shared contracts and utilities.
- `infrastructure/` & `docs/` — Deployment and architecture documentation.

## Setup & Running Locally

### 1. Environment Variables
Copy the example environment file and adjust credentials if needed:

```bash
cp .env.example .env