FROM postgres:18.7-alpine3.25@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5
# The agent runs this image as postgres. The root-only entrypoint helper is unused
# and carries a separate vulnerable Go toolchain in the upstream image.
RUN apk upgrade --no-cache && rm /usr/local/bin/gosu
LABEL io.xarionix.postgres.policy="unix-socket-v1"
USER 70:70
