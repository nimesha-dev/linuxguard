# LinuxGuard API server: migrations + uvicorn (Phase 7).
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini .
COPY server/ server/
COPY rules/ rules/
COPY agent/ agent/
ENV PYTHONPATH=/app

EXPOSE 8000

CMD ["sh", "-c", "python -m alembic -c alembic.ini upgrade head && uvicorn server.api.app:app --host 0.0.0.0 --port 8000"]
