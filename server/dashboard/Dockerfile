# LinuxGuard Streamlit dashboard (Phase 7).
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server/dashboard/ server/dashboard/

EXPOSE 8501

CMD ["streamlit", "run", "server/dashboard/app.py", "--server.address", "0.0.0.0", "--server.port", "8501", "--server.headless", "true"]
