#!/usr/bin/env bash
# Runs a make check prelude step only when its inputs changed since it last passed here.
#
#   scripts/stamp.sh <step> <command...>
#
# A step's key is a SHA-256 over the content of its input files (git's tracked and untracked, not ignored, files under
# the pathspecs below, as they are in the working tree), the step's outputs that git ignores, and the versions of the
# toolchains that produce them. When the key equals the one stored in .bin/stamps/<step> when the step last passed,
# the step is skipped: the same inputs passed before, so they pass again. Otherwise the command runs and, when it
# passes, the key is stored (inputs read before the run, ignored outputs after it, so an edit made during the run
# leaves a key that doesn't match and the next run checks again).
#
# FORCE=1 (make check FORCE=1) runs the step whatever the stamp says. So does CI (set by GitHub Actions, which also
# starts from a clean checkout with no stamps): CI always verifies the generated code from scratch.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

step=${1:?usage: stamp.sh <step> <command...>}
shift
dir=.bin/stamps

# The inputs of each step. gencheck: every generator's input and output (make generate writes the outputs, so they
# are inputs of the check too), the tools that generate, and every go.mod and go.sum (make generate tidies them;
# fmt also checks tidiness on every run). webadmin: the admin's sources and the workspace packages it builds from;
# tests don't change the build. Both: the Makefile and this script.
inputs() {
	case $step in
	gencheck)
		echo Makefile scripts/stamp.sh go.work go.work.sum ':(glob)**/go.mod' ':(glob)**/go.sum' tools api \
			gateway/internal/store gateway/internal/httpapi/oapi-codegen.yaml gateway/internal/httpapi/gen \
			sdk/go/api cli/internal/fakegw/gen web/package.json web/.npmrc web/pnpm-lock.yaml web/pnpm-workspace.yaml \
			web/packages/sdk-ts/package.json web/packages/sdk-ts/src web/apps/admin/security-headers.json \
			gateway/internal/webadmin/security-headers.json web/apps/admin/package.json web/apps/admin/vite.connect.config.ts \
			web/apps/admin/src/connect-page gateway/internal/httpapi/connect_page.js
		;;
	webadmin)
		echo Makefile scripts/stamp.sh web/package.json web/.npmrc web/pnpm-lock.yaml web/pnpm-workspace.yaml web/apps/admin \
			web/packages ':(exclude,glob)web/**/*.test.ts' ':(exclude,glob)web/**/*.test.tsx' \
			':(exclude)web/apps/admin/e2e' ':(exclude)web/apps/admin/e2e-real' ':(exclude)web/apps/admin/e2e-install' \
			':(exclude)web/apps/admin/e2e-review' ':(exclude,glob)web/packages/*/test'
		;;
	*)
		echo "stamp.sh: unknown step $step" >&2
		exit 2
		;;
	esac
}

# Ignored outputs: the admin build the gateway embeds is not in git, so its files are hashed as they are on disk.
outputs() {
	case $step in
	webadmin) find gateway/internal/webadmin/static -type f ! -name README.md -print0 | sort -z | xargs -0r sha256sum ;;
	esac
}

tools() {
	go env GOVERSION
	node --version
	(cd web && pnpm --version)
}

# git ls-files lists a tracked file deleted from the working tree too; it has no content to hash (its absence changes
# the key all the same).
hash_inputs() {
	# shellcheck disable=SC2046 # the pathspecs are words without spaces
	git ls-files -z --cached --others --exclude-standard --deduplicate -- $(inputs) |
		while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done |
		xargs -0r sha256sum
	tools
}

key_in=$(hash_inputs | sha256sum | cut -d' ' -f1)
key_out=$(outputs | sha256sum | cut -d' ' -f1)
if [ -z "${FORCE:-}" ] && [ -z "${CI:-}" ] && [ -f "$dir/$step" ] && [ "$(cat "$dir/$step")" = "$key_in $key_out" ]; then
	echo "$step: skipped, inputs unchanged since it last passed (FORCE=1 runs it)"
	if [ -n "${CHECK_TIMES:-}" ]; then printf 'skip\t%s\n' "$step" >>"$CHECK_TIMES"; fi
	exit 0
fi

rm -f "$dir/$step"
"$@"
mkdir -p "$dir"
echo "$key_in $(outputs | sha256sum | cut -d' ' -f1)" >"$dir/$step"
