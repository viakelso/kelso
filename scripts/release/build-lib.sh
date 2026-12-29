# build-lib.sh: helpers shared by build-dry.sh and build-verify.sh (sourced, not run).
# shellcheck shell=bash

rl_die() { echo "${0##*/}: $*" >&2; exit 1; }

# rl_export COMMIT DEST: the committed tree of COMMIT, exactly (git archive), into the new directory DEST.
rl_export() {
	mkdir -p "$2"
	git -C "$rl_root" archive --format=tar "$1" | tar -x -C "$2"
}

# rl_buildtool SRC OUT: build the packer from the exported source tree SRC (it reads and compares release trees), so
# that uncommitted changes in the checkout don't change the checker.
rl_buildtool() {
	(cd "$1/scripts/release/buildtool" && GOENV=off GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0 go build -trimpath -o "$2" .)
}

# rl_build SRC OUT VARIANT [GOCACHE]: run SRC/scripts/release/build.sh OUT in a varied environment, so that two
# builds differ in everything a reproducible build must not depend on. VARIANT a and b give a different user name and
# home, umask, time zone and locale. GOCACHE, when given, is the Go build cache to use (a new, empty directory makes
# every package compile again, so a leak into compile output that the cache key misses can't hide behind a cache
# hit); otherwise the user's. The module cache, the pnpm store and the base image cache stay shared: their contents
# are checked against hashes. The real user id can't change without privileges; the user's name, home and the build
# path do.
rl_build() {
	local src=$1 out=$2 variant=$3 gocache=${4:-$rl_gocache} home tz mask lang
	home=$(dirname "$out")/home-$variant
	mkdir -p "$home"
	case $variant in
	a) tz=UTC mask=022 lang=C ;;
	b) tz=Pacific/Chatham mask=077 lang=C.UTF-8 ;; # UTC+12:45 or +13:45
	*) rl_die "unknown variant $variant" ;;
	esac
	(
		cd "$src" || exit 1
		umask "$mask"
		env HOME="$home" USER="kelso-builder-$variant" LOGNAME="kelso-builder-$variant" TZ="$tz" LANG="$lang" LC_ALL="$lang" \
			GOCACHE="$gocache" GOMODCACHE="$rl_gomodcache" GOPATH="$rl_gopath" \
			npm_config_store_dir="$rl_pnpm_store" XDG_CACHE_HOME="$home/.cache" \
			KELSO_RELEASE_CACHE="$rl_cache" \
			scripts/release/build.sh "$out"
	)
}

# rl_init: the checkout's root and the shared cache locations, read once with the real user's environment.
rl_init() {
	rl_root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
	rl_gocache=$(go env GOCACHE)
	rl_gomodcache=$(go env GOMODCACHE)
	rl_gopath=$(go env GOPATH)
	rl_pnpm_store=$(cd "$rl_root/web" && pnpm store path)
	rl_cache=${KELSO_RELEASE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kelso-release}
}

# rl_fresh_gocache DIR: DIR as a new, empty Go build cache, unless KELSO_RELEASE_SHARED_GOCACHE=1 (a quicker check
# for development, which then shares the user's cache).
rl_fresh_gocache() {
	if [[ ${KELSO_RELEASE_SHARED_GOCACHE:-} == 1 ]]; then
		echo "$rl_gocache"
	else
		mkdir -p "$1" && echo "$1"
	fi
}
