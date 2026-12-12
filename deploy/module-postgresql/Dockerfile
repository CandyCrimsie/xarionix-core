FROM postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58
# The agent runs this image as postgres. The root-only entrypoint helper is unused
# and carries a separate vulnerable Go toolchain in the upstream image.
RUN apk upgrade --no-cache && rm /usr/local/bin/gosu
LABEL io.xarionix.postgres.policy="unix-socket-v1"
USER 70:70
