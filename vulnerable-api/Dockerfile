# The intentionally-vulnerable demo/test target IntelliFuzz scans
# against locally. Not for anything but local development/demo use -
# see vulnerable-api/app/main.py's own docstrings for the documented
# vulnerabilities.
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

EXPOSE 8001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
