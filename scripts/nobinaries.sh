#!/bin/sh
# Fails if a tracked file is a build artefact: larger than 2 MiB, or a compiled binary (an ELF, Mach-O or PE header),
# whatever its mode. It checks what git would commit (the index), not the working tree. Built binaries belong in
# dist/ (make dist), never in git (.gitignore lists the usual places).
#
# Also fails if a tracked file is one the repository's .gitignore files ignore (added with git add -f): build output,
# or an agent's local settings and notes. Only .gitignore counts, not a contributor's own ignore files, so the result
# is the same on every machine.
set -eu
cd "$(git rev-parse --show-toplevel)"
limit=2097152
tab=$(printf '\t')

# Sizes: "mode object stage<TAB>path"; the path is everything after the tab, spaces included.
bad=$(git ls-files -s | awk -F "$tab" '{ split($1, a, " "); print a[2] " " $2 }' |
	git cat-file --batch-check='%(objectsize) %(rest)' |
	awk -v limit="$limit" '$1 > limit { size = $1; sub(/^[0-9]+ /, ""); print "\n  " $0 " (" size " bytes)" }')

# Headers: the first bytes of every tracked blob, whatever .gitattributes says about text or diff (git's own binary
# detection follows those attributes, so it can't decide which files to read). Only git, head and od: the object id
# is read from the index line, and the path is shown as git quotes it (so any byte in a path is fine). A gitlink has
# no blob here and is skipped.
hdr=$(git ls-files -s | while IFS= read -r line; do
	path=${line#*"$tab"}
	oid=${line#* }
	oid=${oid%% *}
	magic=$(git cat-file blob "$oid" 2>/dev/null | head -c 4 | od -An -tx1 | tr -d ' \n') || true
	case $magic in
	7f454c46 | feedface | feedfacf | cefaedfe | cffaedfe | cafebabe | 4d5a*) printf '\n  %s (compiled binary)' "$path" ;;
	esac
done)
bad="$bad$hdr"

if [ -n "$bad" ]; then
	printf '%s\n' "nobinaries: build output is tracked; remove it from git (and from history if not yet pushed):$bad" >&2
fi

ignored=$(git ls-files -ci --exclude-per-directory=.gitignore)
if [ -n "$ignored" ]; then
	printf '%s\n' "nobinaries: tracked, but .gitignore ignores it; remove it from git (git rm --cached) or change .gitignore:" "$ignored" >&2
fi

if [ -n "$bad$ignored" ]; then exit 1; fi
