#!/usr/bin/env bash
# Throwaway Postgres for tests (make pg-up / pg-down / pg-clean). Needs no root: uses docker if the user can reach
# its daemon, else rootless podman. Listens on 127.0.0.1 only; the data lives in the container and is discarded on down.
# Tests read KELSO_TEST_PG (an admin DSN). `make test` and `make check` start the container when it isn't running and
# remove it again when they exit (also on failure or interrupt); one started with `make pg-up` is left running.
#
#   up       start this checkout's container if needed; print its DSN
#   down     remove this checkout's container
#   url      print the DSN of the running container
#   running  exit 0 if this checkout's container is running
#   clean    remove this checkout's container and every kelso-test-pg-* container whose checkout no longer exists;
#            containers of live checkouts, and unlabelled ones from before the checkout label, are kept and listed
#   clean all  remove every kelso-test-pg-* container on this machine (breaks tests running in other checkouts)
set -euo pipefail

# One container per checkout (worktree), so one agent's pg-down never stops another's tests.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NAME=${KELSO_PG_NAME:-kelso-test-pg-$(printf %s "$ROOT" | sha256sum | cut -c1-8)}
# Host port: KELSO_PG_PORT, or a free one (read back by `url`).
PORT=${KELSO_PG_PORT:-}
# The container's network: host on Linux, bridge elsewhere (KELSO_PG_NETWORK overrides). A bridged container adds a
# veth interface to the host when it starts and removes it when it stops, and Chromium takes each as a change of the
# machine's network: it fails the page loads still connecting with net::ERR_NETWORK_CHANGED. On a machine where
# several checkouts run make check, each starting and removing its own container, the admin's Playwright tests failed
# that way. On the host's network Postgres listens on 127.0.0.1 only, on a free port, and no interface comes or goes.
# Rootless docker's host network is its own namespace, which the host can't reach, so it stays bridged; so does
# Docker Desktop, whose containers run in a VM.
NETWORK=${KELSO_PG_NETWORK:-}
# postgres:17.6-alpine, pinned by digest so every agent tests against the same server.
IMAGE=${KELSO_PG_IMAGE:-docker.io/library/postgres@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94}
# The postgres user's password: random for each container (kept in its kelso.test-pg.pass label, read back by `url`),
# since any local user can reach a server on loopback. A container started before it had one has kelso-test-only.
LEGACY_PASS=kelso-test-only

engine() {
  if [ -n "${KELSO_CONTAINER_ENGINE:-}" ]; then echo "$KELSO_CONTAINER_ENGINE"; return; fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then echo docker; return; fi
  if command -v podman >/dev/null 2>&1; then echo podman; return; fi
  echo "pg.sh: neither docker (usable without sudo) nor podman found" >&2
  exit 1
}

# network prints the network this checkout's container runs on (NETWORK) for engine $1.
network() {
  if [ -n "$NETWORK" ]; then echo "$NETWORK"; return; fi
  if [ "$(uname -s)" != Linux ]; then echo bridge; return; fi
  if [ "$1" = docker ] && docker info --format '{{.OperatingSystem}} {{.SecurityOptions}}' 2>/dev/null |
    grep -qE 'Docker Desktop|rootless'; then
    echo bridge
    return
  fi
  echo host
}

# freeport prints a port nothing listens on at 127.0.0.1, below Linux's default ephemeral range (32768 up), which
# outgoing connections take theirs from. up retries when another process takes it first.
freeport() {
  local p
  for _ in $(seq 1 50); do
    p=$((20000 + RANDOM % 12000))
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "$p"; return; fi
  done
  echo "pg.sh: no free port found" >&2
  exit 1
}

url() {
  local e port pass; e=$(engine)
  # A container on the host's network has its port in a label; a bridged one publishes 5432.
  port=$($e inspect --format '{{index .Config.Labels "kelso.test-pg.port"}}' "$NAME" 2>/dev/null || true)
  if [ -z "$port" ] || [ "$port" = "<no value>" ] || ! running; then
    port=$($e port "$NAME" 5432/tcp 2>/dev/null | head -n1 | sed 's/.*://')
  fi
  if [ -z "$port" ]; then echo "pg.sh: $NAME is not running; run make pg-up" >&2; exit 1; fi
  pass=$($e inspect --format '{{index .Config.Labels "kelso.test-pg.pass"}}' "$NAME" 2>/dev/null || true)
  if [ -z "$pass" ] || [ "$pass" = "<no value>" ]; then pass=$LEGACY_PASS; fi
  echo "postgres://postgres:${pass}@127.0.0.1:${port}/kelso_test?sslmode=disable"
}

# start runs this checkout's container, on network net ($2) with host port $3 (on the host's network, a port of its
# own; bridged, published from 5432, "" for one the engine picks).
start() {
  local e=$1 net=$2 port=$3 pass
  pass=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  local args=(-d --name "$NAME" --label "kelso.test-pg.checkout=$ROOT" --label "kelso.test-pg.pass=$pass"
    -e POSTGRES_PASSWORD="$pass" -e POSTGRES_DB=kelso_test --tmpfs /var/lib/postgresql/data:rw)
  local pg=(-c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300)
  if [ "$net" = host ]; then
    # The image's initdb trusts TCP from loopback, which a bridged container's clients never come from but the
    # host's do on its network: ask them for the password, as the tests that use a wrong one expect.
    args+=(--network host --label "kelso.test-pg.port=$port" -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256)
    pg+=(-c listen_addresses=127.0.0.1 -c port="$port")
  else
    args+=(-p "127.0.0.1:${port}:5432/tcp")
  fi
  $e rm -f "$NAME" >/dev/null 2>&1 || true
  $e run "${args[@]}" "$IMAGE" "${pg[@]}" >/dev/null
}

# ready waits for this checkout's server; it fails at once when the container stopped (its port was taken). The
# image's entrypoint first runs a temporary server for initdb, on the socket of port 5432 and no TCP. A bridged
# container is asked over TCP, which only the real server listens on. On the host's network TCP would reach whatever
# listens on the port, so it is asked over the socket of its own port, which the temporary server doesn't use.
ready() {
  local e=$1 port
  port=$($e inspect --format '{{index .Config.Labels "kelso.test-pg.port"}}' "$NAME" 2>/dev/null || true)
  local how=(-h 127.0.0.1)
  if [ -n "$port" ] && [ "$port" != "<no value>" ]; then how=(-p "$port"); fi
  for _ in $(seq 1 60); do
    if $e exec "$NAME" pg_isready -U postgres -d kelso_test "${how[@]}" >/dev/null 2>&1; then return 0; fi
    running || return 1
    sleep 0.5
  done
  return 1
}

up() {
  local e net; e=$(engine)
  if running; then
    if ready "$e"; then url; return; fi
  else
    KELSO_CONTAINER_ENGINE=$e "$ROOT/scripts/pull-image.sh" "$IMAGE"
    net=$(network "$e")
    for _ in 1 2 3; do
      if [ "$net" = host ]; then start "$e" host "${PORT:-$(freeport)}"; else start "$e" bridge "$PORT"; fi
      if ready "$e"; then url; return; fi
      if running || [ -n "$PORT" ]; then break; fi # still starting, or the port was asked for: don't try another
    done
  fi
  echo "pg.sh: Postgres did not become ready; logs:" >&2
  $e logs "$NAME" >&2 || true
  exit 1
}

down() { local e; e=$(engine); $e rm -f "$NAME" >/dev/null 2>&1 || true; }

running() { local e; e=$(engine); [ -n "$($e ps -q --filter "name=^${NAME}$")" ]; }

clean() {
  local e name dir all=${1:-}; e=$(engine)
  down
  for name in $($e ps -a --filter "name=^kelso-test-pg-" --format '{{.Names}}'); do
    dir=$($e inspect --format '{{index .Config.Labels "kelso.test-pg.checkout"}}' "$name" 2>/dev/null || true)
    [ "$dir" = "<no value>" ] && dir=
    if [ "$all" = all ] || { [ -n "$dir" ] && [ ! -d "$dir" ]; }; then
      echo "pg.sh: removing $name${dir:+ ($dir)}"
      $e rm -f "$name" >/dev/null 2>&1 || true
    elif [ -z "$dir" ]; then
      echo "pg.sh: keeping $name (no checkout label; remove it with \`make pg-clean ALL=1\` once no tests use it)"
    fi
  done
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  url) url ;;
  running) running ;;
  clean) clean "${2:-}" ;;
  *) echo "usage: $0 up|down|url|running|clean [all]" >&2; exit 2 ;;
esac
