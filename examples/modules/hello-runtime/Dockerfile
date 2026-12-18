FROM python:3.13.18-alpine3.25@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client libcrypto3 libssl3 sqlite-libs
ARG HELLO_VERSION=1.0.0
ARG HELLO_READY=true
ENV HELLO_VERSION=${HELLO_VERSION} HELLO_READY=${HELLO_READY} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m pip uninstall --yes pip && rm -rf /usr/local/lib/python3.13/ensurepip \
    && addgroup -S -g 10001 hello && adduser -S -D -H -u 10001 -G hello hello
WORKDIR /app
COPY --chown=10001:10001 --chmod=0644 hello.py ./hello.py
USER 10001:10001
CMD ["/usr/local/bin/python", "-I", "/app/hello.py"]
