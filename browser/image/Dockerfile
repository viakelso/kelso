# The image of a browser session: Debian's Chromium, Neko's server for the live view, and kelso's own first process and
# egress proxy (docs/design/38-browser-sessions.md, The container); and, with --target worker, the image of kelso-browserd.
# `make browser-image` and `kelso browser setup` build both, with the repository as the context, so that the machine needs
# Docker and no Go:
#
#   docker build -f browser/image/Dockerfile --target browser -t kelso-browser .
#
# They aren't published.
FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS programs
WORKDIR /src
# The browser module and the modules it replaces with a folder of the repository (browser/go.mod).
COPY api api
COPY pkg pkg
COPY conformance conformance
COPY sdk/go sdk/go
COPY browser browser
RUN cd browser && GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o /out/ ./cmd/kelso-browser-init \
    ./cmd/kelso-browser-egress ./cmd/kelso-browser-files ./cmd/kelso-browserd

FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS neko
RUN apt-get update && apt-get install -y --no-install-recommends libgstreamer-plugins-base1.0-dev libgstreamer1.0-dev \
    libgtk-3-dev libx11-dev libxcvt-dev libxfixes-dev libxi-dev libxrandr-dev libxtst-dev
WORKDIR /neko
# v3.2.0 by its commit. Its ready-made images carry an old Chromium and a proprietary component.
RUN git init -q && git fetch -q --depth 1 https://github.com/m1k1o/neko.git 92420ca8e4709c1ac49961c4bf5d3cc786d44f0d \
    && git checkout -q FETCH_HEAD
RUN cd server && GOTOOLCHAIN=local go build -trimpath -ldflags "-s -w" -o /neko/neko ./cmd/neko

# kelso-browserd, the worker. It reaches Docker through the socket that it gets mounted, and starts the browsers next to
# itself (38 Where the worker runs). Whoever has that socket is root on a Linux machine with rootful Docker.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS worker
ARG DAY
RUN echo "$DAY" >/etc/kelso-browser-built && apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates docker-cli && rm -rf /var/lib/apt/lists/*
# Its own user. A new volume takes over the owner of the folder it is mounted on.
RUN useradd --uid 10002 --user-group --no-create-home --shell /usr/sbin/nologin kelso-browserd \
    && install -d -o kelso-browserd -g kelso-browserd -m 0700 /var/lib/kelso-browserd \
    && install -d -o kelso-browserd -g kelso-browserd -m 0750 /run/kelso-browser
COPY --from=programs --chmod=0555 /out/kelso-browserd /usr/local/bin/
USER 10002:10002
ENTRYPOINT ["kelso-browserd"]

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS browser
# The day of the build: without it, a second build would take yesterday's Chromium from the cache.
ARG DAY
RUN echo "$DAY" >/etc/kelso-browser-built && apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    ca-certificates chromium fonts-liberation fonts-noto-cjk fonts-noto-color-emoji gstreamer1.0-plugins-base \
    gstreamer1.0-plugins-good gstreamer1.0-pulseaudio gstreamer1.0-x libgtk-3-0t64 libxcvt0 libxfixes3 libxi6 libxrandr2 \
    libxtst6 openbox pulseaudio xvfb && rm -rf /var/lib/apt/lists/*
# Not the id of a person on the machine. The profile's volume takes over the owner and the mode of /profile.
RUN useradd --uid 10001 --user-group --home-dir /home/browser --shell /usr/sbin/nologin browser \
    && install -d -o browser -g browser -m 0700 /profile /home/browser && install -d /run/kelso
COPY --from=neko /neko/neko /usr/local/bin/
COPY --from=neko /neko/LICENSE /usr/share/doc/neko/
COPY --from=programs --chmod=0555 /out/kelso-browser-init /out/kelso-browser-egress /out/kelso-browser-files /usr/local/bin/
COPY --chmod=0555 browser/image/start-browser /usr/local/bin/
