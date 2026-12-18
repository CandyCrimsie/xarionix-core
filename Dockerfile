ARG PYTHON_IMAGE=python:3.13.18-alpine3.25@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_DEFAULT_TIMEOUT=60 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.lock ./
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir -r requirements.lock
COPY pyproject.toml ./
COPY app ./app
COPY scripts ./scripts
COPY sdk/python/src/xarionix_sdk ./sdk/python/src/xarionix_sdk
RUN /opt/venv/bin/pip install --no-deps . && /opt/venv/bin/python -m pip uninstall --yes pip

FROM ${PYTHON_IMAGE} AS base-runtime
# Apply security fixes from the pinned Alpine release branch before the image is scanned.
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client libcrypto3 libssl3 sqlite-libs
ARG VERSION=0.1.0
ARG VCS_REF=unknown
ARG SOURCE_URL=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="Xarionix Core" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.created="${BUILD_DATE}"
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Runtime does not need package installers or their vendored dependency trees.
# This explicit image-only directory is CPython's bundled pip bootstrap, not user data.
RUN python -m pip uninstall --yes pip && rm -rf /usr/local/lib/python3.13/ensurepip \
    && addgroup -S -g 10001 xarionix && adduser -S -D -H -u 10001 -G xarionix xarionix \
    && mkdir -p /var/lib/xarionix/packages \
    && chown 10001:10001 /var/lib/xarionix/packages && chmod 700 /var/lib/xarionix/packages
WORKDIR /srv/core
COPY --from=builder /opt/venv /opt/venv
COPY --chown=10001:10001 app ./app
COPY --chown=10001:10001 scripts ./scripts
COPY --chown=10001:10001 migrations ./migrations
COPY --chown=10001:10001 alembic.ini ./
# COPY preserves restrictive checkout modes (native CI uses umask 0077).
# Only public application code is normalized; CAS/data/secrets remain private.
# The Agent has a different UID and must be able to import this same code.
RUN chmod -R u=rwX,go=rX app scripts migrations && chmod 644 alembic.ini
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "app.server"]

# Separate service target. No Core/installer DB configuration is supplied to this image.
FROM base-runtime AS deployment-agent
USER 0:0
RUN addgroup -S -g 1000 deployment && adduser -S -D -H -u 1000 -G deployment deployment \
    && mkdir -p /var/lib/xarionix/deployment \
    && chown 1000:1000 /var/lib/xarionix/deployment && chmod 700 /var/lib/xarionix/deployment
LABEL org.opencontainers.image.title="Xarionix Deployment Agent"
USER 1000:1000
CMD ["python", "-m", "scripts.deployment_agent"]

# Separate data-plane service and OIDC principal; it never consumes deployment jobs.
FROM deployment-agent AS gateway-agent
LABEL org.opencontainers.image.title="Xarionix Module Gateway Agent"
CMD ["python", "-m", "scripts.gateway_agent"]

# Preserve the default production build as Core, not the Deployment Agent target.
FROM base-runtime AS runtime
