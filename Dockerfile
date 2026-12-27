FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CONAUTH_CONFIG=/app/conauth.yaml \
    CONAUTH_DATABASE_URL=sqlite:////data/conauth.db \
    CONAUTH_HOST=0.0.0.0 \
    CONAUTH_PORT=8080

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 conauth \
    && useradd --system --no-create-home --uid 10002 --shell /usr/sbin/nologin conauth-mcp \
    && mkdir -p /data \
    && chown conauth:conauth /data \
    && chmod 700 /data

COPY pyproject.toml README.md LICENSE ./
COPY conauth ./conauth
COPY conauth.example.yaml /app/conauth.yaml

RUN pip install --no-cache-dir .

# Runtime secrets are required. The process refuses to start if they are missing.
USER conauth
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["python", "-m", "conauth"]
