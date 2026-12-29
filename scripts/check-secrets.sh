#!/usr/bin/env bash
# make check-secrets: gitleaks (pinned, tools/gitleaks/fetch.sh) with .gitleaks.toml over
#
#   1. the full history of HEAD: every commit's diff, binary files included, and for a merge what its author changed
#      while merging (git 2.35 or newer);
#   2. the working tree: every tracked file and every untracked one git doesn't ignore, as it is on disk, and what is in
#      gzip, zip and tar archives, told by their file names (.gz, .tgz, .zip, ...).
#
# Not scanned: commit messages and authors; symbolic links; archives that are only in the history; and the paths
# gitleaks' default configuration skips: go.mod, go.sum, go.work, lock files (pnpm-lock.yaml, ...), images, fonts, PDF and
# Office files, .bin and .exe, node_modules, parts of vendor/, and .gitleaks.toml itself. The full list is [allowlist] in
# config/gitleaks.toml of the gitleaks release.
#
# Both always run, and the output names the rule, file, line and commit but never the value found. A path is
# printed as it is: this check doesn't know the list of private names. Only HEAD's history
# counts: other local branches, stashes and worktrees of this clone are not what gets pushed.
#
# A shallow clone has no full history: locally that is a notice, in CI (CI set) a failure (checkout needs fetch-depth: 0).
#
# A real secret that is found is revoked first; removing it from the tree doesn't take it out of the history. A test
# value that is clearly fake gets an entry with its reason in .gitleaks.toml.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
gitleaks=$PWD/.bin/gitleaks
config=$PWD/.gitleaks.toml

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The findings by place only: gitleaks' own output shows the text around a value even with --redact.
echo '{{ range . }}  {{ .File }}:{{ .StartLine }}: {{ .RuleID }}{{ if .Commit }} (commit {{ .Commit }}){{ end }}
{{ end }}' >"$tmp/report.tmpl"
flags=(--no-banner --no-color --redact --config "$config" --gitleaks-ignore-path /dev/null --ignore-gitleaks-allow
	--report-format template --report-template "$tmp/report.tmpl")

if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
	if [[ -n ${CI:-} ]]; then
		echo "check-secrets: this is a shallow clone, so the history can't be checked" \
			"(actions/checkout needs fetch-depth: 0)" >&2
		exit 1
	fi
	echo "check-secrets: NOTICE, this is a shallow clone: only the commits it has are checked (git fetch --unshallow)"
fi

git ls-files -z --cached --others --exclude-standard --deduplicate |
	while IFS= read -r -d '' f; do if [[ -f $f && ! -L $f ]]; then printf '%s\0' "$f"; fi; done >"$tmp/files"
mkdir "$tmp/tree"
tar -cf - --null -T "$tmp/files" | tar -xf - -C "$tmp/tree"
# gitleaks opens a .tar.gz but passes over the same file named .tgz; the report below gives the real name.
find "$tmp/tree" -type f -iname '*.tgz' -exec sh -c 'for f; do mv "$f" "$f.tar.gz"; done' _ {} +

rc=0
"$gitleaks" git "${flags[@]}" --report-path "$tmp/history" --log-opts="--full-history --remerge-diff --text HEAD" . >"$tmp/history.log" 2>&1 &
history=$!
(cd "$tmp/tree" && "$gitleaks" dir "${flags[@]}" --report-path "$tmp/tree.found" --max-archive-depth 3 .) >"$tmp/tree.log" 2>&1 || rc=1
wait "$history" || rc=1

# gitleaks exits 0 when it could not read something (git log failing, for one) and only logs an error.
if grep -qE ' (ERR|FTL) ' "$tmp/tree.log" "$tmp/history.log" || ! grep -qE ' [1-9][0-9]* commits scanned' "$tmp/history.log"; then
	rc=1
fi

echo "check-secrets: working tree"
cat "$tmp/tree.log"
if [[ -s $tmp/tree.found ]]; then sed -E 's/(\.[Tt][Gg][Zz])\.tar\.gz/\1/' "$tmp/tree.found"; fi
echo "check-secrets: history of HEAD"
cat "$tmp/history.log"
if [[ -s $tmp/history ]]; then cat "$tmp/history"; fi
if [[ $rc -ne 0 ]]; then
	echo "check-secrets: FAILED (CONTRIBUTING.md, Private names and secrets)" >&2
	exit 1
fi
