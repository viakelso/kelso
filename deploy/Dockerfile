# One image per binary (16 Artefacts): a static Go binary on distroless/static, running as nonroot.
# The release workflow builds the binaries (CGO_ENABLED=0, -trimpath; `make webadmin` first, so kelso-gateway
# embeds the admin build, else its admin pages answer 404) and then this image once per binary:
#
#   docker build -f deploy/Dockerfile --build-arg BINARY=linux_amd64/kelso-gateway -t …/kelso-gateway dist/release
#
# The build context is a release tree (scripts/dist.sh): the binary and licenses/, the licence and notice files.
#
# The base is pinned by digest (gcr.io/distroless/static-debian12:nonroot, multi-arch index).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG BINARY
COPY --chmod=0555 ${BINARY} /usr/local/bin/kelso
COPY licenses/ /usr/share/doc/kelso/
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/kelso"]
