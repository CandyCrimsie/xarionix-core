FROM python:3.13.18-alpine3.25@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client libcrypto3 libssl3 sqlite-libs
ARG HELLO_VERSION=2.0.0
ARG HELLO_DATA_SCHEMA=1
ENV HELLO_VERSION=${HELLO_VERSION} HELLO_DATA_SCHEMA=${HELLO_DATA_SCHEMA} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m pip install --no-cache-dir 'psycopg[binary]==3.3.4' \
    && python -m pip uninstall --yes pip \
    && addgroup -S -g 10001 hello && adduser -S -D -H -u 10001 -G hello hello
WORKDIR /app
COPY --chown=10001:10001 sdk/python/src/xarionix_sdk /usr/local/lib/python3.13/site-packages/xarionix_sdk
COPY --chown=10001:10001 --chmod=0644 examples/modules/hello-business-postgresql/hello.py examples/modules/hello-business-postgresql/migrate.py ./
COPY --chown=10001:10001 --chmod=0644 examples/modules/hello-business-postgresql/module-sdk-v1.json examples/modules/hello-business-postgresql/manifest.json ./
USER 10001:10001
CMD ["/usr/local/bin/python", "-I", "/app/hello.py"]
