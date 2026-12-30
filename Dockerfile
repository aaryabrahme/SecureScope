FROM python:3.13-slim

# Keep 0.0.0.0 inside the container only; publish to localhost on the host:
#   docker run --rm -p 127.0.0.1:8000:8000 -v securescope_data:/app/data securescope-api
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECURESCOPE_DB_PATH=/app/data/securescope.db \
    SECURESCOPE_HOST=0.0.0.0 \
    SECURESCOPE_PORT=8000

WORKDIR /app

RUN addgroup --system appuser && adduser --system --ingroup appuser appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config.py constants.py logger.py ./
COPY api/ ./api/
COPY scanner/ ./scanner/
COPY core/ ./core/
COPY intelligence/ ./intelligence/
COPY anomaly/ ./anomaly/
COPY sample_data/ ./sample_data/
COPY reports/unified/security_report.json ./reports/unified/security_report.json
COPY reports/latest/insider_risk.csv ./reports/latest/insider_risk.csv

RUN mkdir -p /app/data /app/logs && chown -R appuser:appuser /app/data /app/logs

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["python", "-m", "api.main"]
