# The image of a browser session: Debian's Chromium, Neko's server for the live view, and kelso's own first process and
# egress proxy (docs/design/38-browser-sessions.md, The container); and, with --target worker, the image of kelso-browserd.
# `make browser-image` and `kelso browser setup` build both, with the repository as the context, so that the machine needs
# Docker and no Go:
#
#   docker build -f browser/image/Dockerfile --target browser -t kelso-browser .
#
# They aren't published.
ARG DEBIAN_SNAPSHOT=20270101T181204Z
ARG DEBIAN_SECURITY_SNAPSHOT=20270101T181204Z

FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS programs
WORKDIR /src
# The browser module and the modules it replaces with a folder of the repository (browser/go.mod).
COPY api api
COPY pkg pkg
COPY conformance conformance
COPY sdk/go sdk/go
COPY browser browser
COPY scripts/release/buildtool scripts/release/buildtool
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY --chmod=0555 browser/image/go-inventory /usr/local/bin/
RUN cd scripts/release/buildtool && GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/image-notices .
RUN cd browser && GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o /out/ ./cmd/kelso-browser-init \
    ./cmd/kelso-browser-egress ./cmd/kelso-browser-files ./cmd/kelso-browserd
RUN cd browser && GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 go-inventory /inventory/browser /src/THIRD_PARTY_NOTICES.md \
    ./cmd/kelso-browser-init ./cmd/kelso-browser-egress ./cmd/kelso-browser-files
RUN cd browser && GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 go-inventory /inventory/worker /src/THIRD_PARTY_NOTICES.md ./cmd/kelso-browserd
COPY --chmod=0444 LICENSE /inventory/browser/LICENSE
COPY --chmod=0444 LICENSE /inventory/worker/LICENSE

FROM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS neko
ARG DEBIAN_SNAPSHOT
ARG DEBIAN_SECURITY_SNAPSHOT
COPY --chmod=0555 browser/image/apt-snapshot browser/image/package-inventory /usr/local/bin/
RUN apt-snapshot "$DEBIAN_SNAPSHOT" "$DEBIAN_SECURITY_SNAPSHOT" && apt-get update && apt-get install -y --no-install-recommends libgstreamer-plugins-base1.0-dev libgstreamer1.0-dev \
    libgtk-3-dev libx11-dev libxcvt-dev libxfixes-dev libxi-dev libxrandr-dev libxtst-dev \
    gstreamer1.0-plugins-base gstreamer1.0-plugins-good
WORKDIR /neko
# v3.2.0 by its commit. Its ready-made images carry an old Chromium and a proprietary component.
RUN git init -q && git fetch -q --depth 1 https://github.com/m1k1o/neko.git 92420ca8e4709c1ac49961c4bf5d3cc786d44f0d \
    && git checkout -q FETCH_HEAD
COPY --chmod=0444 browser/image/neko-keys.patch /neko-keys.patch
RUN git apply /neko-keys.patch
RUN cd server && GOTOOLCHAIN=local go build -trimpath -ldflags "-s -w" -o /neko/neko ./cmd/neko
COPY --from=programs /usr/local/bin/image-notices /usr/local/bin/
COPY --chmod=0555 browser/image/go-inventory browser/image/package-inventory browser/image/jpeg-plugins /usr/local/bin/
RUN touch /copied-notices && cd server && GOTOOLCHAIN=local go-inventory /inventory/neko /copied-notices ./cmd/neko \
    && cp /neko/LICENSE /inventory/neko/LICENSE
RUN jpeg-plugins / /jpeg
COPY --from=programs /inventory/browser /inventory/kelso

# kelso-browserd, the worker. It reaches Docker through the socket that it gets mounted, and starts the browsers next to
# itself (38 Where the worker runs). Whoever has that socket is root on a Linux machine with rootful Docker.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS worker
ARG DEBIAN_SNAPSHOT
ARG DEBIAN_SECURITY_SNAPSHOT
COPY --chmod=0555 browser/image/apt-snapshot browser/image/package-inventory /usr/local/bin/
RUN apt-snapshot "$DEBIAN_SNAPSHOT" "$DEBIAN_SECURITY_SNAPSHOT" && apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates docker-cli && rm -rf /var/lib/apt/lists/*
# Its own user. A new volume takes over the owner of the folder it is mounted on.
RUN useradd --uid 10002 --user-group --no-create-home --shell /usr/sbin/nologin kelso-browserd \
    && install -d -o kelso-browserd -g kelso-browserd -m 0700 /var/lib/kelso-browserd \
    && install -d -o kelso-browserd -g kelso-browserd -m 0750 /run/kelso-browser
COPY --from=programs --chmod=0555 /out/kelso-browserd /usr/local/bin/
COPY --from=programs /inventory/worker /usr/share/kelso-image/go/kelso
COPY --chmod=0444 browser/image/Dockerfile /usr/share/kelso-image/build.Dockerfile
RUN package-inventory / /usr/share/kelso-image/debian \
    && cp /etc/apt/sources.list.d/kelso.sources /usr/share/kelso-image/apt-sources.sources
USER 10002:10002
ENTRYPOINT ["kelso-browserd"]

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS browser
ARG DEBIAN_SNAPSHOT
ARG DEBIAN_SECURITY_SNAPSHOT
COPY --chmod=0555 browser/image/apt-snapshot browser/image/package-inventory /usr/local/bin/
RUN apt-snapshot "$DEBIAN_SNAPSHOT" "$DEBIAN_SECURITY_SNAPSHOT" && apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    ca-certificates chromium fonts-liberation fonts-noto-cjk fonts-noto-color-emoji libgstreamer1.0-0 \
    libgstreamer-plugins-base1.0-0 libjpeg62-turbo libxdamage1 libgtk-3-0t64 libxcvt0 libxfixes3 libxi6 libxrandr2 \
    libxtst6 openbox xvfb && rm -rf /var/lib/apt/lists/*
# Not the id of a person on the machine. The profile's volume takes over the owner and the mode of /profile.
RUN useradd --uid 10001 --user-group --home-dir /home/browser --shell /usr/sbin/nologin browser \
    && install -d -o browser -g browser -m 0700 /profile /home/browser && install -d /run/kelso /etc/chromium/policies/managed
COPY --from=neko /neko/neko /usr/local/bin/
COPY --from=neko /neko/LICENSE /usr/share/doc/neko/
COPY --from=neko /jpeg/lib/ /usr/local/lib/kelso-gstreamer/
COPY --from=neko /jpeg/inventory/ /usr/share/kelso-image/copied-plugins/
COPY --from=neko /inventory/ /usr/share/kelso-image/go/
ENV GST_PLUGIN_PATH_1_0=/usr/local/lib/kelso-gstreamer
# Typing a character without a key of its own changes the keyboard (neko-keys.patch). openbox would set up its shortcuts
# anew each time, which takes so long that clicks wait and then land where the pointer is by then. They never change.
RUN sed -i 's|^<keyboard>$|&<rebindOnMappingNotify>no</rebindOnMappingNotify>|' /etc/xdg/openbox/rc.xml \
    && grep -q '<keyboard><rebindOnMappingNotify>no<' /etc/xdg/openbox/rc.xml
# Chromium runs as another user and skips a policy it can't read, without a word. A checkout made with a strict umask has
# 0600. The policy's folder is made above: COPY would give a new one the file's mode, and nobody could enter it.
COPY --chmod=0444 browser/image/browser-policies.json /etc/chromium/policies/managed/kelso.json
COPY --chmod=0444 browser/image/browser-policies.json /usr/share/kelso-image/browser-policies.json
COPY --from=programs --chmod=0555 /out/kelso-browser-init /out/kelso-browser-egress /out/kelso-browser-files /usr/local/bin/
COPY --chmod=0555 browser/image/start-browser /usr/local/bin/

# kelso-browserd reads this: only an image with neko-keys.patch gets keys for characters beyond the US keyboard.
LABEL com.viakelso.browser.any-character=yes

COPY --chmod=0444 browser/image/Dockerfile /usr/share/kelso-image/build.Dockerfile
RUN package-inventory / /usr/share/kelso-image/debian \
    && cp /etc/apt/sources.list.d/kelso.sources /usr/share/kelso-image/apt-sources.sources

# docker build --target inventory --output type=local,dest=browser-inventory -f browser/image/Dockerfile .
FROM scratch AS inventory
COPY --from=worker /usr/share/kelso-image/ /worker/
COPY --from=browser /usr/share/kelso-image/ /browser/
