# build-goenv.sh: the Go environment of a release build (sourced by build.sh, and by the buildtool test that proves
# it). Every variable the go command reads that can change a build's output is set here, and the builder's go env
# file is ignored (GOENV=off), so `go env -w GOEXPERIMENT=…` or `GOFIPS140=…` on the build machine can't change a
# digest. An empty variable doesn't pin anything for the go command (it then falls back to the env file), which is
# why GOENV is off and the rest are unset or set to an explicit value.
# shellcheck shell=bash

export GOENV=off
export GOFIPS140=off
export CGO_ENABLED=0
export GOAMD64=v1 GOARM64=v8.0
export GOFLAGS=-mod=readonly
unset GOEXPERIMENT GO386 GOARM GOMIPS GOMIPS64 GOPPC64 GORISCV64 GOWASM GOROOT_FINAL
