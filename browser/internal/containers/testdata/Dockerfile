# The image kelso ships, with the tools the trial needs.
ARG IMAGE
FROM ${IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends curl iproute2 procps socat && rm -rf /var/lib/apt/lists/*
COPY --chmod=0555 start-doors /usr/local/bin/
