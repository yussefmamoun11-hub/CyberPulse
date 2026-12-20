FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir --default-timeout=300 --retries=10 -r requirements.txt

COPY . .


# Run the API and Celery worker as an unprivileged runtime user.
RUN groupadd --system cyberpulse \
    && useradd --system --gid cyberpulse --home-dir /home/cyberpulse \
       --create-home --shell /usr/sbin/nologin cyberpulse \
    && chown -R cyberpulse:cyberpulse /app
USER cyberpulse

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
