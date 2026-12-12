# syntax=docker/dockerfile:1
# ---- build stage: compile/install every wheel into a throwaway venv --------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY requirements.txt ./
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r requirements.txt


# ---- runtime stage: slim image, non-root user ----------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SQLITE_DB_PATH=/app/data/audit_logs.db \
    PORT=8000

RUN groupadd --system --gid 1001 bodyguard \
    && useradd --system --uid 1001 --gid bodyguard --home-dir /app --shell /usr/sbin/nologin bodyguard

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=bodyguard:bodyguard app ./app
COPY --chown=bodyguard:bodyguard simulate_attack.py ./

RUN mkdir -p /app/data && chown -R bodyguard:bodyguard /app/data /app

USER bodyguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, httpx; sys.exit(0 if httpx.get('http://127.0.0.1:8000/health', timeout=3).status_code == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
