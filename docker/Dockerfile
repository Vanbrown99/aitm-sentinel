# Build from the project root:  docker build -f docker/Dockerfile -t aitm-sentinel .
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend \
    MPLCONFIGDIR=/tmp/matplotlib

WORKDIR /app

# Dependencies first so this layer is cached until requirements.txt changes.
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

COPY backend backend
COPY frontend frontend
COPY lab lab
COPY scripts scripts
COPY docker/entrypoint.py docker/entrypoint.py

# Unprivileged user; /data is the only writable location (database, ML models, reports).
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin sentinel \
    && mkdir /data && chown sentinel:sentinel /data
USER sentinel

ENV APP_ENV=production \
    DATABASE_URL=sqlite:////data/aitm_sentinel.db \
    ML_MODELS_DIR=/data/ml \
    REPORTS_DIR=/data/reports

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"]

CMD ["python", "docker/entrypoint.py"]
