#!/usr/bin/env bash
# Broker dependency allow-list (docs/design/17, Module boundaries): every module the broker's non-test packages
# depend on must be the standard library, viakelso.com/kelso/{api,pkg,broker}, or listed in broker/ALLOWED_DEPS;
# pkg/evidence must not appear at all (ADR-0022; ADR-0038: the broker's one WebAuthn parser is pkg/passkey, for owner
# confirmations, while approval statements stay out).
set -euo pipefail
cd "$(dirname "$0")/../broker"

allowed=$(grep -v '^\s*#' ALLOWED_DEPS | sed '/^\s*$/d')
deps=$(go list -deps -f '{{if not .Standard}}{{.ImportPath}} {{with .Module}}{{.Path}}{{end}}{{end}}' ./...)
fail=0
while read -r pkg mod; do
  [ -z "$pkg" ] && continue
  case "$pkg" in
    viakelso.com/kelso/pkg/evidence|viakelso.com/kelso/pkg/evidence/*)
      echo "brokerdeps: $pkg is forbidden in the broker (ADR-0022, ADR-0038)" >&2; fail=1; continue ;;
  esac
  case "$mod" in
    viakelso.com/kelso/api|viakelso.com/kelso/pkg|viakelso.com/kelso/broker) continue ;;
  esac
  if ! grep -qxF "$mod" <<<"$allowed"; then
    echo "brokerdeps: $pkg (module ${mod:-?}) is not in broker/ALLOWED_DEPS" >&2; fail=1
  fi
done <<<"$deps"
exit $fail
