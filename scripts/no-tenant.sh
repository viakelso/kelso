#!/usr/bin/env bash
# no-tenant.sh: fail on "tenant", a "ten_" id or the "kelso.ten" claim in a tracked file outside
# scripts/no-tenant.allow (docs/design/29, Risks: missed occurrences). After the rename to workspace the old name stays
# only in history and in the signed formats a later version changes; a stray one in a log field, a metric label, a
# problem text, a new id or a claim fails here.
set -euo pipefail
cd "$(dirname "$0")/.."

# Three spellings of the old name: the word (any case), a "ten_" id and the "kelso.ten" claim. git grep finds the
# candidates; awk keeps whole words only, so "often_" or "kelso.tenancy" don't match.
out=$(git grep -n -I -i -E 'tenant|ten_|kelso\.ten' -- . | awk -v allow=scripts/no-tenant.allow '
	BEGIN {
		while ((getline l < allow) > 0) {
			if (l ~ /^#/ || l ~ /^[[:space:]]*$/) continue
			i = index(l, " :: ")
			n++
			if (i) { path[n] = substr(l, 1, i - 1); line[n] = substr(l, i + 4) } else { path[n] = l; line[n] = "" }
		}
	}
	{
		i = index($0, ":"); f = substr($0, 1, i - 1); rest = substr($0, i + 1)
		j = index(rest, ":"); text = substr(rest, j + 1)
		if (tolower(text) !~ /tenant/ && text !~ /(^|[^[:alnum:]_])ten_/ && text !~ /kelso\.ten([^[:alnum:]_]|$)/) next
		for (k = 1; k <= n; k++) if (f ~ path[k] && (line[k] == "" || text ~ line[k])) next
		print
	}')
if [[ -n $out ]]; then
	echo "\"tenant\", \"ten_\" or \"kelso.ten\" outside scripts/no-tenant.allow (the name is workspace; docs/design/29):"
	echo "$out"
	exit 1
fi
