# Prebuilt pinned strfry image (multi-arch OCI index: linux/amd64 + linux/arm64)
# with stdlib Python 3 added strictly for the ShardBee write-policy plugin.
# Never compiles C++ from source during CI deploys.

FROM ghcr.io/hoytech/strfry@sha256:4773acf70ba58196ba9f5b3dcf73de59aaa500e1ce6460c97ed7d788683a72e4

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER root

RUN apk add --no-cache python3 \
 && rm -rf /var/cache/apk/*

COPY deploy/relay/strfry.conf /app/strfry.conf
COPY deploy/relay/write_policy.py /app/write_policy.py
COPY deploy/relay/entrypoint.py /app/entrypoint.py

RUN id -u strfry >/dev/null 2>&1 || adduser -D -h /app -s /bin/sh strfry \
 && mkdir -p /app/strfry-db \
 && chmod 0644 /app/strfry.conf \
 && chmod 0755 /app/write_policy.py /app/entrypoint.py \
 && chown strfry:strfry /app/strfry.conf /app/write_policy.py /app/entrypoint.py /app/strfry-db

USER strfry
WORKDIR /app

EXPOSE 7777

ENTRYPOINT ["python3", "/app/entrypoint.py"]
