FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Install NLP dependencies
COPY nlp_engine/requirements.txt /app/nlp_engine/requirements.txt

RUN pip install --no-cache-dir --default-timeout=300 --retries=10 \
    -r /app/nlp_engine/requirements.txt

# Install the spaCy base model required for NER training
RUN python -m spacy download en_core_web_sm

# Copy project NLP source code and datasets
COPY nlp_engine/ /app/nlp_engine/

# Rebuild all trained model artifacts from tracked project sources
RUN python -m nlp_engine.intent.train_domain_v4 \
    && python -m nlp_engine.intent.train_day2 \
    && python -m nlp_engine.ner.train_day2 \
    && python -m nlp_engine.relation_extraction.train_day2

EXPOSE 8001

CMD ["uvicorn", "nlp_engine.api.main:app", "--host", "0.0.0.0", "--port", "8001"]


# Run model inference as an unprivileged runtime user.
# Model artifacts are built above while the image is being assembled.
RUN groupadd --system cyberpulse \
    && useradd --system --gid cyberpulse --home-dir /home/cyberpulse \
       --create-home --shell /usr/sbin/nologin cyberpulse \
    && chown -R cyberpulse:cyberpulse /app

USER cyberpulse
