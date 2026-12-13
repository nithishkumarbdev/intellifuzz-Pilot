# IntelliFuzz's own backend (app.main:app) - exposes /health, /execute,
# and /scan (the n8n automation boundary, Phase 9).
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY examples/ ./examples/

# reports/ is where scan output lands - mounted as a volume in
# docker-compose.yml so results survive a container restart.
RUN mkdir -p /app/reports

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
