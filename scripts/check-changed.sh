#!/usr/bin/env bash
# make check-changed: the checks for what this branch changes, the command to iterate with. make check stays the gate.
#
# The changed files are those of `git diff --name-only $BASE...HEAD` (BASE defaults to main) plus the working tree's
# uncommitted and untracked files. Each picks its checks:
#
#   Go files of a module     gofmt on them; go vet, golangci-lint and go test -race on their packages; go vet on the
#                            packages that import them (they must still compile); the kelso_e2e variants where the
#                            package has them; brokerdeps when broker, pkg or api changed; sqlguard on the packages
#                            (its own test vets the whole workspace, and is in a package that did not change)
#   screen, browser          also make test-timing
#   a module's go.mod/go.sum go mod tidy -diff, and the module's packages as above, and govulncheck
#   web/                     make web (pnpm check); web/apps/admin also make e2e-real, web/packages/sdk-ts also
#                            make sdk-ts-dev
#   MCP code                 make mcp-conformance (conformance/mcp, gateway/internal/mcpserver, cli/internal/mcpshim)
#   Markdown                 nothing extra: the prelude's link check (scripts/linkcheck.mjs) runs every time
#   shell scripts, workflows shellcheck, actionlint
#   workflows, Go files      ci-guard (a new Go package needs a CI test shard)
#   files Go code reads      the Go packages whose files name them (a test vector, a schema, a design document, a
#                            web file: git grep for its last two path elements, the way tests spell such paths)
#   what a release links     make notices, when Go files, a go.mod, web/ or scripts/notices.sh changed
#   generator inputs         nothing extra: the prelude's gencheck (stamped) runs whenever its inputs changed
#   any file                 make check-secrets and make check-names (private names and secrets can be anywhere)
#   anything else            (the Makefile, tools/, go.work, lint config, deploy/, ...) runs make check in full
#
# It always runs the prelude first (links, tools, web-install, gencheck, webadmin; the last two skip when their inputs
# are unchanged), then its lanes in parallel, prefixed [leaks], [go], [web], [stack] and [other], and prints each step's time.
# PLAN=1 prints what it would run and stops.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
root=$PWD
BIN=$root/.bin
base=${BASE:-main}
modules=(api pkg broker browser gateway screen connectors cli sdk/go conformance)

if ! git rev-parse -q --verify "$base^{commit}" >/dev/null; then
	echo "check-changed: no $base to compare with (BASE=<ref>)" >&2
	exit 2
fi

mapfile -t files < <({
	git diff --no-renames --name-only "$base...HEAD"
	git diff --no-renames --name-only HEAD
	git ls-files --others --exclude-standard
} | sort -u)

# The module a path belongs to (the longest module directory it is under), or nothing.
module_of() {
	local m best=
	for m in "${modules[@]}"; do
		case $1 in "$m"/*) if [ ${#m} -gt ${#best} ]; then best=$m; fi ;; esac
	done
	echo "$best"
}

# The Go package directory a file belongs to: its directory, or for testdata and other non-Go directories the nearest
# directory above it with Go files, within the module.
pkg_dir_of() {
	local d m=$2
	d=$(dirname "$1")
	while [ "$d" != "$m" ] && [ "$d" != . ]; do
		if [ -d "$d" ] && compgen -G "$d/*.go" >/dev/null && [[ $d != */testdata && $d != */testdata/* ]]; then break; fi
		d=$(dirname "$d")
	done
	echo "$d"
}

declare -A gopkgs=() gomods=() tidymods=()
gofiles=() shfiles=() full=()
web=0 admin=0 sdkts=0 mcp=0 workflows=0 brokerdeps=0 notices=0
for f in "${files[@]}"; do
	case $f in
	*.md | scripts/linkcheck.mjs | scripts/linkcheck.test.mjs) continue ;;
	docs/* | LICENSE | NOTICE | .github/ISSUE_TEMPLATE/*) continue ;;
	.github/workflows/* | .github/actions/* | scripts/ci-guard.* | scripts/test-shards.txt) workflows=1; continue ;;
	scripts/release/buildtool/*) full+=("$f"); continue ;;
	scripts/notices.sh) shfiles+=("$f"); notices=1; continue ;;
	*.sh) shfiles+=("$f"); continue ;;
	web/*)
		web=1
		case $f in web/apps/admin/*) admin=1 ;; web/packages/sdk-ts/*) sdkts=1 ;; web/package.json | web/pnpm-*) admin=1 sdkts=1 ;; esac
		continue
		;;
	esac
	case $f in conformance/mcp/* | gateway/internal/mcpserver/* | cli/internal/mcpshim/*) mcp=1 ;; esac
	m=$(module_of "$f")
	if [ -z "$m" ]; then
		full+=("$f")
		continue
	fi
	case $m in broker | pkg | api) brokerdeps=1 ;; esac
	case $f in
	*/go.mod | */go.sum)
		if [ "$(dirname "$f")" = "$m" ]; then
			gomods[$m]=1 tidymods[$m]=1
			continue
		fi
		;;
	esac
	if [[ $f == *.go && -f $f ]]; then gofiles+=("$f"); fi
	d=$(pkg_dir_of "$f" "$m")
	if [ "$d" = "$m" ] && ! compgen -G "$m/*.go" >/dev/null; then
		gomods[$m]=1 # a file at the module root that is no package's: check the module
	else
		gopkgs[$d]=1
	fi
done

# Go packages outside the changed file's own that read it: tests load test vectors, schemas, design documents and
# web files by relative paths (../../api/testvectors/aead.json), which the package mapping above can't see.
readers=()
for f in "${files[@]}"; do
	case $f in *.go) continue ;; */*) readers+=("$(basename "$(dirname "$f")")/$(basename "$f")") ;; esac
done
if [ ${#readers[@]} -gt 0 ]; then
	while IFS= read -r g; do
		m=$(module_of "$g")
		[ -n "$m" ] && gopkgs[$(dirname "$g")]=1
	done < <(printf '%s\n' "${readers[@]}" | sort -u | git grep -lF -f - -- "${modules[@]/%//*.go}" || true)
fi

if [ ${#files[@]} -eq 0 ]; then
	echo "check-changed: nothing changed against $base"
	exit 0
fi

if [ ${#full[@]} -gt 0 ]; then
	echo "check-changed: no narrower check covers ${full[*]}; running make check"
	[ -n "${PLAN:-}" ] && exit 0
	make --no-print-directory check
	exit
fi

e2e_tagged() { grep -lq '^//go:build.*kelso_e2e' "$1"/*.go 2>/dev/null; }
# A package all of whose Go files need kelso_e2e (conformance/cmd/kelso-dev): plain go vet and go test refuse it.
e2e_only() {
	local g
	for g in "$1"/*.go; do grep -q '^//go:build.*kelso_e2e' "$g" 2>/dev/null || return 1; done
}

# relpkg dir module: the package pattern of dir inside its module, "." for the module's root package (screen).
relpkg() { if [ "$1" = "$2" ]; then echo .; else echo "./${1#"$2"/}"; fi; }

# Go: the package patterns per module, ./rel/dir relative to the module, or ./... for a module whose go.mod changed.
declare -A modpkgs=()
for d in "${!gopkgs[@]}"; do
	m=$(module_of "$d/x")
	[ -n "${gomods[$m]:-}" ] && continue
	[ -d "$d" ] || continue # a package deleted whole: its importers show up in vet below
	e2e_only "$d" && continue
	modpkgs[$m]+=" $(relpkg "$d" "$m")"
done
for m in "${!gomods[@]}"; do modpkgs[$m]=" ./..."; done

# The import paths of the changed packages, for the reverse dependencies.
changed_imports=()
for m in "${!modpkgs[@]}"; do
	# shellcheck disable=SC2086 # package patterns
	mapfile -t -O ${#changed_imports[@]} changed_imports < <(cd "$m" && go list ${modpkgs[$m]} 2>/dev/null || true)
done

go_steps=() # "name|command"
if [ ${#gofiles[@]} -gt 0 ]; then
	go_steps+=("gofmt|out=\$(gofmt -l ${gofiles[*]} | grep -v '/gen/' || true); if [ -n \"\$out\" ]; then echo 'gofmt needed:'; echo \"\$out\"; exit 1; fi")
fi
for m in "${!tidymods[@]}"; do
	go_steps+=("tidy $m|cd $m && go mod tidy -diff >/dev/null || { echo 'go mod tidy needed in $m'; exit 1; }")
done
for m in $(printf '%s\n' "${!modpkgs[@]}" | sort); do
	p=${modpkgs[$m]# }
	go_steps+=("vet $m|cd $m && $root/scripts/vet.sh $p")
	go_steps+=("lint $m|cd $m && $BIN/golangci-lint run --allow-parallel-runners --config $root/.golangci.yml $p")
	go_steps+=("sqlguard $m|(cd gateway && go build -o $BIN/sqlguard ./internal/store/sqlguard/cmd/sqlguard) && cd $m && $root/scripts/vet.sh -vettool=$BIN/sqlguard $p")
done
if [ ${#changed_imports[@]} -gt 0 ]; then
	# Every workspace package that imports a changed one, directly or not, per module, not already checked above.
	declare -A rdeps=()
	want=$(printf '%s\n' "${changed_imports[@]}")
	for m in "${modules[@]}"; do
		while IFS=' ' read -r ip deps; do
			[ -n "$ip" ] || continue
			grep -qxF "$ip" <<<"$want" && continue
			for c in "${changed_imports[@]}"; do
				if [[ " $deps " == *" $c "* ]]; then
					rdeps[$m]+=" $ip"
					break
				fi
			done
		done < <(cd "$m" && go list -f '{{.ImportPath}} {{join .Deps " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... 2>/dev/null || true)
	done
	for m in $(printf '%s\n' "${!rdeps[@]}" | sort); do
		go_steps+=("vet importers $m|cd $m && $root/scripts/vet.sh ${rdeps[$m]}")
	done
fi
for d in "${!gopkgs[@]}"; do
	case $d in broker/cmd/kelso-broker | gateway/cmd/kelso-gateway | conformance/cmd/kelso-dev) ;; *) continue ;; esac
	[ -n "${gomods[$(module_of "$d/x")]:-}" ] && continue
	if e2e_tagged "$d"; then
		m=$(module_of "$d/x")
		go_steps+=("vet $d (kelso_e2e)|cd $m && $root/scripts/vet.sh -tags kelso_e2e $(relpkg "$d" "$m")")
		go_steps+=("lint $d (kelso_e2e)|cd $m && $BIN/golangci-lint run --allow-parallel-runners --build-tags kelso_e2e --config $root/.golangci.yml $(relpkg "$d" "$m")")
	fi
done
if [ ${#modpkgs[@]} -gt 0 ]; then
	pats=()
	for m in $(printf '%s\n' "${!modpkgs[@]}" | sort); do
		for p in ${modpkgs[$m]}; do pats+=("./$m${p#.}"); done
	done
	go_steps+=("test|go test -race -count=1 -timeout 20m ${pats[*]}")
	if [ -n "${modpkgs[screen]:-}${modpkgs[browser]:-}" ]; then go_steps+=("test-timing|make --no-print-directory test-timing"); fi
	for d in broker/cmd/kelso-broker gateway/cmd/kelso-gateway; do
		m=${d%%/*}
		if [ -n "${gopkgs[$d]:-}" ] || [ -n "${gomods[$m]:-}" ]; then
			go_steps+=("test $d (kelso_e2e)|cd $m && go test -race -count=1 -tags kelso_e2e -run '^TestE2E' $(relpkg "$d" "$m")")
		fi
	done
fi
if [ "$brokerdeps" = 1 ]; then go_steps+=("brokerdeps|scripts/brokerdeps.sh"); fi
for m in "${!tidymods[@]}"; do go_steps+=("vuln $m|cd $m && $BIN/govulncheck ./..."); done

web_steps=()
if [ "$web" = 1 ]; then web_steps+=("web|make --no-print-directory web"); fi
stack_steps=()
if [ "$admin" = 1 ]; then stack_steps+=("e2e-real|make --no-print-directory WEBADMIN_BUILT=1 e2e-real"); fi
# The tests of these packages with the tag kelso_e2e are sdk-ts-dev's.
for d in conformance/cmd/kelso-dev conformance/cmd/kelso-fake-managed conformance/managed conformance/managed/fake; do
	if [ -n "${gopkgs[$d]:-}${gomods[conformance]:-}" ]; then sdkts=1; fi
done
if [ "$sdkts" = 1 ]; then stack_steps+=("sdk-ts-dev|make --no-print-directory sdk-ts-dev"); fi
if [ "$mcp" = 1 ]; then stack_steps+=("mcp-conformance|make --no-print-directory mcp-conformance"); fi

other_steps=()
if [ "$web" = 1 ] || [ ${#gofiles[@]} -gt 0 ] || [ ${#tidymods[@]} -gt 0 ]; then notices=1; fi
if [ "$notices" = 1 ]; then other_steps+=("notices|make --no-print-directory notices"); fi
if [ ${#shfiles[@]} -gt 0 ]; then other_steps+=("shellcheck|$BIN/shellcheck -x -P SCRIPTDIR ${shfiles[*]}"); fi
if [ "$workflows" = 1 ]; then other_steps+=("actionlint|make --no-print-directory actionlint"); fi
if [ "$workflows" = 1 ] || [ ${#gofiles[@]} -gt 0 ]; then other_steps+=("ci-guard|make --no-print-directory ci-guard"); fi

case " ${files[*]} " in *docker-seccomp.sh* | */containers/seccomp/*) other_steps+=("docker-seccomp|make --no-print-directory docker-seccomp") ;; esac

leak_steps=("check-names|make --no-print-directory check-names" "check-secrets|make --no-print-directory check-secrets")

echo "check-changed: ${#files[@]} file(s) changed against $base"
show() {
	local lane=$1
	shift
	local s
	for s in "$@"; do printf '  %-6s %s\n' "$lane" "${s%%|*}"; done
}
show prelude links tools web-install gencheck webadmin
show leaks "${leak_steps[@]}"
show go "${go_steps[@]}"
show web "${web_steps[@]}"
show stack "${stack_steps[@]}"
show other "${other_steps[@]}"
[ -n "${PLAN:-}" ] && exit 0

# Runs a lane's steps in order, timed; the first failure stops the lane.
run_lane() {
	local lane=$1 s
	shift
	for s in "$@"; do
		"$root/scripts/checktimes.sh" run "$lane" "${s%%|*}" bash -euo pipefail -c "${s#*|}" || return
	done
}
prefix() { while IFS= read -r l || [ -n "$l" ]; do printf '[%s] %s\n' "$1" "$l"; done; }

start=$(date +%s%3N)
mkdir -p "$BIN"
CHECK_TIMES=$BIN/check-times.$$
export CHECK_TIMES
: >"$CHECK_TIMES"
rc=0
make --no-print-directory check-prelude || rc=$?
if [ "$rc" = 0 ]; then
	(run_lane leaks "${leak_steps[@]}" 2>&1 | prefix leaks) &
	pids=($!)
	if [ ${#go_steps[@]} -gt 0 ]; then
		(run_lane go "${go_steps[@]}" 2>&1 | prefix go) &
		pids+=($!)
	fi
	if [ ${#web_steps[@]} -gt 0 ]; then
		(KELSO_E2E_WORKERS=${KELSO_E2E_WORKERS:-3} KELSO_E2E_SLOW=${KELSO_E2E_SLOW:-3} run_lane web "${web_steps[@]}" 2>&1 | prefix web) &
		pids+=($!)
	fi
	if [ ${#stack_steps[@]} -gt 0 ]; then
		(run_lane stack "${stack_steps[@]}" 2>&1 | prefix stack) &
		pids+=($!)
	fi
	if [ ${#other_steps[@]} -gt 0 ]; then
		(run_lane other "${other_steps[@]}" 2>&1 | prefix other) &
		pids+=($!)
	fi
	for p in "${pids[@]}"; do wait "$p" || rc=$?; done
fi
"$root/scripts/checktimes.sh" report "$CHECK_TIMES" "$start" | sed 's/^make check:/make check-changed:/'
rm -f "$CHECK_TIMES"
if [ "$rc" != 0 ]; then
	echo "make check-changed: FAILED"
	exit "$rc"
fi
echo "make check-changed: OK (make check is still the gate)"
