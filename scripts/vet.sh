#!/usr/bin/env bash
# vet.sh ARGS...: go vet ARGS, in the current directory. Without -trimpath when it has to report something.
#
# With -trimpath (the Makefile's GOFLAGS) worktrees share the Go build cache, and with it vet's findings, which Go
# stores with the absolute path of the worktree that found them first. A finding could then name a file of another
# worktree, so a failing vet runs again without -trimpath. It fails whatever the second run says.
set -euo pipefail

if out=$(go vet "$@" 2>&1); then
	if [ -n "$out" ]; then printf '%s\n' "$out" >&2; fi
	exit 0
fi
if go vet -trimpath=false "$@"; then
	printf '%s\n' "$out" >&2
	echo "vet.sh: go vet failed with -trimpath and passed without it; the paths above can be another worktree's" >&2
fi
exit 1
