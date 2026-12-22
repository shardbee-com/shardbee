# Slim, libtorrent-free container image for the ShardBee Public Web Catalog.
# Runs `shardbee-catalog` (read-only Nostr indexer + HTTP/SSR web catalog).

FROM python:3.13-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY LICENSES ./LICENSES
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
 && pip wheel --no-cache-dir --no-build-isolation --no-deps --wheel-dir /wheels .

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY --from=builder /wheels/*.whl /tmp/wheels/

# Install only the catalog's runtime deps (aiohttp + coincurve + pillow for og:image cards)
# and the wheel with --no-deps so libtorrent is never pulled into this image.
RUN pip install --no-cache-dir "aiohttp>=3.14.5,<4" "coincurve>=21.0.0,<22" "pillow>=13,<14" \
 && pip install --no-cache-dir --no-deps /tmp/wheels/*.whl \
 && rm -rf /tmp/wheels \
 && useradd --system --no-create-home --uid 10001 catalog \
 && mkdir -p /var/lib/shardbee-catalog /var/lib/shardbee-crawler /var/lib/shardbee-torrents /var/lib/shardbee-metrics /run/shardbee-egress \
 && chown catalog:catalog /var/lib/shardbee-catalog /var/lib/shardbee-crawler /var/lib/shardbee-torrents /var/lib/shardbee-metrics /run/shardbee-egress \
 && chmod 0700 /run/shardbee-egress

USER catalog
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]

ENTRYPOINT ["shardbee-catalog"]
# Safe showcase default. Override CMD (or `command:` in docker-stack.yml) with
# `--db /var/lib/shardbee-catalog/catalog.sqlite3 --relay wss://...` for live mode.
CMD ["--host", "0.0.0.0", "--port", "8080", "--demo"]
