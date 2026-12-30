# For the trial only: Neko's base image with Debian's Chromium. The image kelso ships will be built from Debian alone.
FROM ghcr.io/m1k1o/neko/base:3.2.0@sha256:37fb9f9f6a34608f7d25fa0ed0ecccb6c4ef9563dc2feaf8cc493cb43939fce5
RUN apt-get update && apt-get install -y --no-install-recommends chromium openbox socat iproute2 && rm -rf /var/lib/apt/lists/*
# Not the id of a person on the machine: it would own the directory with the sockets.
RUN usermod -u 10001 neko && groupmod -g 10001 neko && chown -R neko:neko /home/neko /tmp/runtime-neko /tmp/.X11-unix /var/log/neko
COPY kelso-browser-init kelso-browser-egress start-browser start-viewer start-doors /usr/local/bin/
HEALTHCHECK NONE
ENTRYPOINT []
CMD []
