#!/usr/bin/env bash
# The scripted rename of "tenant" to "workspace" (docs/design/29, The name "workspace" everywhere). It was run once to
# make the rename; a branch opened before it rebases by running it on its own tree, then `make generate`:
#
#   scripts/workspace-rename.sh            # every tracked file the rename covers
#   scripts/workspace-rename.sh FILE...    # only these
#
# It never touches what must keep the old name: the ADRs and design notes (history; each is updated when next edited)
# and signed test vectors. The rules per file kind are in scripts/workspace-rename/main.go.
#
# TypeScript and JSON get only the text rule, which can't tell a wire key from a name: it also rewrites keys that must
# stay "tenant", such as the audit entry member (12 Entry shape, hashed into every entry) and the
# fields of signed test vectors. Review the TS and JSON diff and revert those keys by hand; the lines that may keep
# the old name are listed in scripts/no-tenant.allow, and `make notenant` checks the rest.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then
  mapfile -t files < <(git ls-files -- \
      '*.go' '*.sql' '*.yaml' '*.yml' '*.proto' '*.cddl' '*.ts' '*.tsx' '*.json' '*.sh' '*.md' \
    | grep -Ev '^docs/adr/' \
    | grep -Ev '^docs/design/' \
    | grep -Ev '(^|/)testvectors/|/test/vectors/' \
    | grep -Ev '^scripts/workspace-rename' \
    | grep -Ev '(^|/)node_modules/|pnpm-lock\.yaml$' \
    | xargs -r grep -l -i -E 'tenant|\bten\b|Ten\b|\bten_' || true)
  # Design notes renamed in the same change (29, The name "workspace" everywhere): the data model, the public API,
  # operations.
  files+=(docs/design/11-data-model-and-keys.md docs/design/13-public-api-and-integrations.md docs/design/16-operations.md)
  set -- "${files[@]}"
fi

bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
(cd scripts/workspace-rename && GOWORK=off go build -o "$bin/workspace-rename" main.go)
"$bin/workspace-rename" "$@"

# The query file named after tenancy follows the table it queries.
if [ -f gateway/internal/store/queries/tenancy.sql ]; then
  git mv gateway/internal/store/queries/tenancy.sql gateway/internal/store/queries/workspaces.sql
  # -f: the rewrite above has already modified the generated file; `make generate` recreates it as workspaces.sql.go.
  if [ -f gateway/internal/store/tenancy.sql.go ]; then
    git rm -q -f gateway/internal/store/tenancy.sql.go
  fi
fi
